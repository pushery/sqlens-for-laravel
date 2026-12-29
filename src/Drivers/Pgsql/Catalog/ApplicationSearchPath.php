<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Catalog;

/**
 * The application's search path, recorded before a reading pins its own.
 *
 * A reading session runs with nothing but `pg_catalog` on its path, so that no function or operator
 * it names can resolve in a schema somebody else may write to. The names a MIGRATION writes still
 * resolve on the path the application connects with: `Schema::table('orders', …)` means the
 * `orders` an unqualified name finds there, and so does a bare name in a grant, a lock or a
 * statistics lookup. Asked of the pinned session, `pg_table_is_visible()`, `to_regclass()` and
 * `current_schema()` would answer about `pg_catalog` alone and find none of them.
 *
 * So the path is recorded once, inside the read transaction and before the pin, into settings that
 * end with the transaction, and every answer about a bare name reads it from there.
 *
 * What is recorded is the path the reading connection was opened with. It is the application's where that
 * connection is configured with the same `search_path` and its role may use every schema on it: the server
 * leaves a schema without `USAGE` out.
 *
 * What a whole name means is the server's own answer, not one put together here: a name that needs its
 * quotes, a schema in front of it and the type of a routine's argument are all looked up on the path.
 * For that one lookup {@see self::applyStatement()} puts the path back.
 */
final readonly class ApplicationSearchPath
{
    /** The path as the server searches it, implicit schemas included, in their order. */
    public const string EFFECTIVE = 'sqlens.search_path';

    /** The path as configured, without the implicit schemas: what `current_schemas(false)` answers. */
    public const string EXPLICIT = 'sqlens.explicit_search_path';

    /** The path as written, `"$user"` included: what `SHOW search_path` answers. */
    public const string CONFIGURED = 'sqlens.configured_search_path';

    /**
     * The statement that records all three, local to the transaction it runs in.
     *
     * @return literal-string
     */
    public static function recordStatement(): string
    {
        return "select pg_catalog.set_config('".self::EFFECTIVE."', pg_catalog.current_schemas(true)::text, true),"
            ." pg_catalog.set_config('".self::EXPLICIT."', pg_catalog.current_schemas(false)::text, true),"
            ." pg_catalog.set_config('".self::CONFIGURED."', pg_catalog.current_setting('search_path'), true)";
    }

    /**
     * The statement that puts the application's own path back for the rest of the transaction it runs in,
     * as {@see self::recordStatement()} found it.
     *
     * Functions and operators resolve on that path as well, and a schema on it may be one somebody else
     * writes to. So what runs behind this statement is one lookup of a name through a `to_reg*()`
     * function, written with every name qualified, and the reading ends with it.
     *
     * @return literal-string
     */
    public static function applyStatement(): string
    {
        return "select pg_catalog.set_config('search_path', pg_catalog.current_setting('".self::CONFIGURED."'), true)";
    }

    /**
     * Whether the relation aliased `$class` is the one an unqualified name finds on the application's
     * path, which is what `pg_table_is_visible()` answers for the session's own path: the first
     * schema on the path holding a relation of that name.
     *
     * Every fragment here is a literal, and typed so: the statements it lands in are checked for a
     * runtime value assembled into their text, and none reaches them through this class.
     *
     * @param  literal-string  $class
     * @return literal-string
     */
    public static function visible(string $class): string
    {
        return $class.'.relnamespace = ('
            .'select c2.relnamespace from pg_catalog.pg_class c2'
            .' join pg_catalog.pg_namespace n2 on n2.oid = c2.relnamespace'
            .' where c2.relname = '.$class.'.relname'
            .' and n2.nspname = any('.self::effective().')'
            .' order by pg_catalog.array_position('.self::effective().', n2.nspname)'
            .' limit 1)';
    }

    /**
     * `pg_catalog.to_regclass()` over a name as a migration writes it. A qualified name is looked up
     * as it stands; a bare one is qualified first with the schema the application's path finds it
     * in, and stays bare, and so unresolved, when no schema on that path holds it.
     *
     * Takes the three bindings {@see self::regclassBindings()} returns.
     *
     * @return literal-string
     */
    public static function regclass(): string
    {
        return 'pg_catalog.to_regclass(coalesce(('
            .'select pg_catalog.format(\'%I.%I\', n2.nspname, c2.relname) from pg_catalog.pg_class c2'
            .' join pg_catalog.pg_namespace n2 on n2.oid = c2.relnamespace'
            .' where pg_catalog.strpos(?, \'.\') = 0 and c2.relname = ?'
            .' and n2.nspname = any('.self::effective().')'
            .' order by pg_catalog.array_position('.self::effective().', n2.nspname)'
            .' limit 1), ?))';
    }

    /** @return list<string> */
    public static function regclassBindings(string $name): array
    {
        return [$name, $name, $name];
    }

    /**
     * Whether a routine of a name without argument types is there at all: a qualified name in the schema
     * it names, a bare one in every schema on the application's path. `to_regproc()` answers null for a
     * name that several routines share as it does for one that none has, and this tells the two apart.
     * The name is split as the server splits an identifier, so a quoted part keeps its case.
     *
     * Takes one binding, the name.
     *
     * @return literal-string
     */
    public static function routineExists(): string
    {
        return 'exists (select 1 from pg_catalog.pg_proc p2'
            .' join pg_catalog.pg_namespace n2 on n2.oid = p2.pronamespace,'
            .' pg_catalog.parse_ident(?) as ident(parts)'
            .' where p2.proname = ident.parts[pg_catalog.array_length(ident.parts, 1)]'
            .' and case when pg_catalog.array_length(ident.parts, 1) > 1 then n2.nspname = ident.parts[1]'
            .' else n2.nspname = any('.self::effective().') end)';
    }

    /**
     * The schema an object of the name lands in when a statement creates it: the one the name gives, or
     * for a bare name the first schema on the application's path that exists. Null when that path names
     * none. The name is split as the server splits an identifier, and what follows it is left out, so the
     * argument types of a routine are no part of it.
     *
     * Takes one binding, the name.
     *
     * @return literal-string
     */
    public static function landingSchema(): string
    {
        return 'coalesce((select case when pg_catalog.array_length(ident.parts, 1) > 1 then ident.parts[1] end'
            .' from pg_catalog.parse_ident(?, false) as ident(parts)), '.self::currentSchema().'::text)';
    }

    /**
     * The schemas the application's path names, without the implicit ones, as a `name[]`.
     *
     * @return literal-string
     */
    public static function explicit(): string
    {
        return 'pg_catalog.current_setting(\''.self::EXPLICIT.'\')::name[]';
    }

    /**
     * The entries of the path as written, as rows of `name` and `rank`: `$user` as it stands, and a schema the
     * reading role may not use as well, which {@see self::explicit()} leaves out. They are split as the server
     * splits them, where a name in quotes keeps its case and a bare one is folded to lower case.
     *
     * @return literal-string
     */
    public static function named(): string
    {
        return 'select coalesce(pg_catalog.replace(e.part[1], \'""\', \'"\'), pg_catalog.lower(e.part[3] collate pg_catalog."C")) as name, e.rank'
            .' from pg_catalog.regexp_matches(pg_catalog.current_setting(\''.self::CONFIGURED.'\'), \'"(([^"]|"")*)"|([^\s,"]+)\', \'g\')'
            .' with ordinality as e(part, rank)';
    }

    /**
     * Whether the path names `"$user"`, the entry PostgreSQL resolves to the schema named after the
     * role of each session rather than to one schema for every session.
     *
     * @return literal-string
     */
    public static function namesTheUser(): string
    {
        return 'pg_catalog.strpos(pg_catalog.current_setting(\''.self::CONFIGURED.'\'), \'$user\') > 0';
    }

    /**
     * What `current_schema()` answers for the application: the first schema on its path that exists.
     *
     * @return literal-string
     */
    public static function currentSchema(): string
    {
        return '('.self::explicit().')[1]';
    }

    /** @return literal-string */
    private static function effective(): string
    {
        return 'pg_catalog.current_setting(\''.self::EFFECTIVE.'\')::name[]';
    }
}
