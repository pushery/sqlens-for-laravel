<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\TruncateReach;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;

/**
 * The tables a `TRUNCATE` empties beyond the ones it names, as the catalog links them.
 *
 * PostgreSQL empties the heirs and partitions of a table written without `ONLY` along with it, and asks for no
 * right on them. `CASCADE` adds every table with a foreign key to an emptied one, then the tables that
 * reference those, until no new one comes. It takes `ACCESS EXCLUSIVE` on each and asks for `TRUNCATE` there.
 * `RESTART IDENTITY` starts the sequences of all emptied tables over, which it allows their owner alone.
 *
 * A foreign key to a partitioned table has one row in `pg_constraint` for the table and one for each of its
 * partitions, and the row of a partition names the one it belongs to. From a single partition PostgreSQL
 * climbs to the key of the whole table and takes everything that references it, the partitions of a
 * referencing table included. The query climbs the same way.
 */
final readonly class TruncatedTables
{
    /**
     * The tables the statement names, with the descendants it takes along, as `named`, and the foreign keys
     * `CASCADE` follows from there as `followed`.
     *
     * Takes two bindings, each an array of oids: the tables written without `ONLY` and those written with it.
     */
    private const string REACH = <<<'SQL'
        with recursive heirs as (
            select pg_catalog.unnest(?::pg_catalog.oid[]) as oid
             union
            select i.inhrelid from pg_catalog.pg_inherits i join heirs h on h.oid = i.inhparent
        ), named as (
            select h.oid from heirs h
             union
            select pg_catalog.unnest(?::pg_catalog.oid[])
        ), followed as (
            select k.oid, k.conrelid, k.confrelid, k.conparentid
              from pg_catalog.pg_constraint k
              join named m on m.oid = k.confrelid
             where k.contype = 'f'
             union
            select k.oid, k.conrelid, k.confrelid, k.conparentid
              from followed f
              join pg_catalog.pg_constraint k
                on k.confrelid = f.conrelid
                or k.oid = f.conparentid
                or (f.conparentid = 0 and k.confrelid = f.confrelid)
             where k.contype = 'f'
        )
        SQL;

    /** The tables `CASCADE` goes on to. One the statement names, or empties as a descendant, is none of them. */
    private const string BEYOND_THE_NAMED = 'select f.conrelid as oid from followed f except select m.oid from named m';

    /** The table `t` as a statement writes it, with quotes where a name needs them. */
    private const string AS_WRITTEN = 'pg_catalog.format(\'%I.%I\', n.nspname, t.relname)';

    /** The table `t` as the catalog holds it, which is how the activity views and the freeze clocks are read. */
    private const string AS_HELD = 'n.nspname || \'.\' || t.relname';

    /**
     * The tables the `CASCADE` of each `TRUNCATE` among the statements goes on to, sorted for each statement
     * and without repeats. PostgreSQL locks them as it locks the ones the statement names.
     *
     * A foreign key the run adds itself is not in the catalog yet. The table it is added to is one the run names.
     *
     * @param  list<CapturedStatement>  $statements
     * @return list<string>
     */
    public static function reachedByCascade(ReaderSession $session, array $statements): array
    {
        $tables = [];

        foreach ($statements as $statement) {
            $truncate = TruncateStatement::read($statement->judgedSql() ?? $statement->rawSql);

            if ($truncate instanceof TruncateStatement && $truncate->reach->cascades) {
                $tables = [...$tables, ...self::among($session, $truncate->reach, self::BEYOND_THE_NAMED, self::AS_HELD, 'true', [])];
            }
        }

        return array_values(array_unique($tables));
    }

    /**
     * The tables `CASCADE` empties beyond the named ones and the role holds no `TRUNCATE` on.
     *
     * @return list<string>
     */
    public static function withoutTruncate(ReaderSession $session, string $role, TruncateReach $reach): array
    {
        return self::among(
            $session,
            $reach,
            self::BEYOND_THE_NAMED,
            self::AS_WRITTEN,
            'not pg_catalog.has_table_privilege(?, t.oid, \'TRUNCATE\')',
            [$role],
        );
    }

    /**
     * The emptied tables that own a sequence and do not belong to the role. A sequence of a table always has
     * the owner of that table.
     *
     * @return list<string>
     */
    public static function withSequencesOfOthers(ReaderSession $session, string $role, TruncateReach $reach): array
    {
        return self::among(
            $session,
            $reach,
            'select m.oid from named m'.($reach->cascades ? ' union select f.conrelid from followed f' : ''),
            self::AS_WRITTEN,
            'exists (select 1 from pg_catalog.pg_depend d join pg_catalog.pg_class s on s.oid = d.objid and s.relkind = \'S\''
            .' where d.classid = \'pg_catalog.pg_class\'::pg_catalog.regclass and d.objsubid = 0'
            .' and d.refclassid = \'pg_catalog.pg_class\'::pg_catalog.regclass and d.refobjid = t.oid and d.refobjsubid > 0'
            .' and d.deptype in (\'a\', \'i\') and not pg_catalog.pg_has_role(?, s.relowner, \'USAGE\'))',
            [$role],
        );
    }

    /**
     * The emptied tables the condition holds for, schema-qualified and sorted.
     *
     * @param  literal-string  $emptied  which of the tables in reach the question is about
     * @param  literal-string  $spelling  how the answer writes a table
     * @param  literal-string  $condition  about the table `t`
     * @param  list<string>  $bindings  what the condition is asked with
     * @return list<string>
     */
    #[RawSql(reason: 'walks pg_inherits, pg_constraint and pg_depend the way the server does; which tables a TRUNCATE empties has no other representation')]
    private static function among(ReaderSession $session, TruncateReach $reach, string $emptied, string $spelling, string $condition, array $bindings): array
    {
        $walk = self::REACH;
        $named = [self::oidsOf($session, $reach->withDescendants), self::oidsOf($session, $reach->alone)];

        $rows = $session->read(static fn (Connection $db): array => $db->select(
            <<<SQL
                select {$spelling} as relation
                  from ({$walk} {$emptied}) emptied
                  join pg_catalog.pg_class t on t.oid = emptied.oid
                  join pg_catalog.pg_namespace n on n.oid = t.relnamespace
                 where {$condition}
                 order by relation
                SQL,
            [...$named, ...$bindings],
        ));

        $tables = [];

        foreach ($rows as $row) {
            if (is_object($row) && property_exists($row, 'relation') && is_string($row->relation)) {
                $tables[] = $row->relation;
            }
        }

        return $tables;
    }

    /**
     * The oids of the tables that are there, as an array literal, each found on the search path the migrations
     * connect with. One that is not is created by the run, so nothing descends from it or references it before
     * the run, and the role owns its sequences.
     *
     * @param  list<string>  $tables
     */
    #[RawSql(reason: 'resolves a name through to_regclass(); which table a name means on a search path is the server own answer and has no other representation')]
    private static function oidsOf(ReaderSession $session, array $tables): string
    {
        $oids = [];

        foreach ($tables as $table) {
            $row = $session->read(static function (Connection $db) use ($table): array {
                $db->statement(ApplicationSearchPath::applyStatement());

                return $db->select('select pg_catalog.to_regclass(?)::pg_catalog.oid::pg_catalog.int8 as oid', [$table]);
            })[0] ?? null;

            $oid = is_object($row) ? $row->oid ?? null : null;

            if (is_numeric($oid)) {
                $oids[] = (int) $oid;
            }
        }

        return '{'.implode(',', $oids).'}';
    }
}
