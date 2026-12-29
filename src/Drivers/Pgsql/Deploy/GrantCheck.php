<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Canonical\QuotedIdentifier;
use Pushery\SQLens\Categories\Category;
use Pushery\SQLens\Contracts\PreflightCheck;
use Pushery\SQLens\Deploy\CheckResult;
use Pushery\SQLens\Deploy\Checks\PreflightStateUnreadable;
use Pushery\SQLens\Deploy\DeployNotice;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\PreflightContext;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Deploy\RequiredPrivileges;
use Pushery\SQLens\Deploy\TruncateReach;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Findings\CredentialRedactor;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\Location;
use Pushery\SQLens\Findings\UndeterminedReason;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Rules\RuleDocumentationUrl;
use Pushery\SQLens\Rules\StabilityTier;
use Pushery\SQLens\Severity\Severity;
use Pushery\SQLens\Subjects\SchemaObjectType;
use Pushery\SQLens\Subjects\SubjectContext;
use Throwable;

/**
 * Whether the role running the migrations may actually do what they ask for.
 *
 * The failure this catches is the one that wastes a deploy window: `migrate --force` runs, applies
 * four of nine migrations, and stops on a permission the role never had. The schema is now
 * half-migrated, the application is deployed against the other half, and the fix is a rollback under
 * time pressure.
 *
 * ## Why PostgreSQL answers this and we do not
 *
 * `has_table_privilege(role, object, privilege)` follows role INHERITANCE on its own — a role that
 * holds the grant through two levels of membership answers true, and reimplementing that traversal
 * would be a second opinion about the server's own rules.
 *
 * Ownership needs a different question, and that is the whole reason
 * {@see PrivilegeClass::Ownership} exists: `ALTER TABLE` cannot be granted on PostgreSQL. It
 * requires ownership, so the question is `pg_has_role(role, relowner, 'USAGE')` and no `GRANT`
 * answers it. A check that asked for a privilege here would advise something nobody can do.
 *
 * ## An object that does not exist yet is not a missing privilege
 *
 * A migration that creates a table names an object the catalog has never seen, and asking
 * `has_table_privilege` about it raises. So existence is established first, and an absent object is
 * judged at the SCHEMA instead — which is the right question anyway: creating a table needs `CREATE`
 * on the schema, not anything on a table that is not there.
 *
 * ## A statement that may replace an object asks two questions
 *
 * `CREATE OR REPLACE` needs `CREATE` on the schema and, where a routine or a view of that name is there, its
 * ownership as well. Which one it replaces is a question about the schema the new one lands in: one of the
 * same name further down the search path stays as it is.
 *
 * ## A name is looked up only in a schema the role may use
 *
 * Owning an object is not enough to change it. Without `USAGE` on its schema the server does not find it, so
 * {@see SchemaUsage} asks for that right beside the ones on the object.
 *
 * ## Some rights are on the database
 *
 * A schema, a publication and an object of the session alone are in no schema, so the right to create one is asked
 * of the database. A schema the run creates belongs to the role that runs it, and {@see CreatedByTheRun} leaves out
 * what the statements do in there. Every question is answered as things stand before the run, so that class leaves the
 * run open where it goes on after it gave an object away in a way the question does not cover. After a table or a
 * routine was given away, only some statements do that. The others, another `ALTER TABLE` for one, are asked about as
 * before.
 *
 * ## A statement can go on to tables it does not name
 *
 * A column of a partitioned table changes in every partition, and one of a table others inherit from in every
 * heir. PostgreSQL asks for the owner of each, and owning the table above says nothing about them. Which tables
 * those are is in the catalog, so {@see TablesBelow} answers with the ones the right is missing on.
 *
 * ## The server says which object a name means
 *
 * A migration writes `orders`, `"Orders"` or `touch_updated_at(mood)`, and the server looks each part up
 * on the search path of the connection. The sealed session runs on a pinned path, so the name is resolved
 * once on the path the reading connection was opened with, and the object is asked about by its oid from
 * then on. That is what the migration means where both connections have the same path.
 */
final readonly class GrantCheck implements PreflightCheck
{
    public const string ID = 'DEPLOY.PREFLIGHT.MISSING_PRIVILEGE';

    /**
     * Missing OWNERSHIP, which is a different finding from a missing grant.
     *
     * Its own id because the two send a reader to different actions and because the confusion
     * between them is the expensive one: a role can hold every grant on a table and still be unable
     * to `ALTER` it. A check that reported both under one id would let somebody read "missing
     * privilege", run the `GRANT` it names, and watch the next deploy fail identically.
     */
    public const string OWNERSHIP_ID = 'DEPLOY.CONTEXT.GRANT.OWNERSHIP_MISSING';

    /** How many of the tables below a named one a finding spells out. */
    private const int NAMED_BELOW = 5;

    public function id(): string
    {
        return self::ID;
    }

    public function appliesTo(string $driver): bool
    {
        return $driver === 'pgsql';
    }

    public function run(PreflightContext $context): CheckResult
    {
        if ($context->pending->isEmpty()) {
            return CheckResult::pass(self::ID);
        }

        $requirements = RequiredPrivileges::forPending($context->pending, new PgsqlTargetlessPrivileges, new PgsqlFurtherPrivileges);

        if ($requirements === []) {
            return CheckResult::pass(self::ID);
        }

        $role = $context->migrationRole;

        if ($role === null) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::MigrationRoleUnknown,
                'the configuration does not say which role runs the '
                .'migrations, so whose privileges to ask about is unknown. Set the `username` on the '
                .'migration connection — an empty one is not a role, and asking about it would '
                .'certify a role that does not exist.',
            );
        }

        // Asked once, before any privilege question, because a role that does not exist makes every
        // one of them raise with the same message — and that message reads as "the grants could not
        // be read", which sends somebody to study ACLs over what is almost always a typo in the
        // connection's `username`.
        //
        // Not a failure. A role that does not exist has no privileges, so reporting every
        // requirement as missing would be technically true and useless: the deploy is not short of
        // a grant, it is pointed at nobody.
        if (! $this->roleExists($context, $role)) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::MigrationRoleMissing,
                'the role the `username` of the migration connection names does not exist on this '
                    .'server. Nothing was established about any privilege — check that `username` '
                    .'before reading grants.',
            );
        }

        $requirements = CreatedByTheRun::withoutWhatItOwns($context->session, $role, $requirements, $context->pending);
        $findings = [];
        $unanswered = [];
        $unusable = [];

        // Asked before the rights on the objects and apart from them. Where the migrations and this check share
        // a role, the server refuses that role every lookup in such a schema, and the refusal alone would leave
        // the missing right an unanswered question.
        try {
            $unusable = SchemaUsage::missing($context->session, $role, $requirements);
        } catch (Throwable $failure) {
            $unanswered[] = 'the schemas the statements name objects in: the server refused the privilege question ('
                .new CredentialRedactor()->redact($failure->getMessage()).')';
        }

        foreach (array_unique($unusable) as $schema) {
            $finding = $this->withoutUsage($context, $role, $schema);
            $findings[$finding->message] = $finding;
        }

        foreach ($requirements as $requirement) {
            if (! $requirement->isDerived()) {
                // The derivation could not say what this object needs, so this check cannot say
                // whether the role has it. Carried through rather than dropped: an object nobody
                // classified must not end up looking like an object nobody had to be allowed to
                // touch.
                $unanswered[] = $requirement->object.': '.$requirement->undeterminedReason;

                continue;
            }

            try {
                $answer = $this->isAllowed($context, $role, $requirement);
            } catch (Throwable $failure) {
                $unanswered[] = $requirement->object.': the server refused the privilege question ('
                    .new CredentialRedactor()->redact($failure->getMessage()).')';

                continue;
            }

            // The search path passes over a schema its role may not use, and the question about CREATE goes to the
            // next one or to none. What is missing is named above then.
            $schema = $unusable[$requirement->sortKey()] ?? null;
            $isPassedOver = $schema !== null && $answer['atSchema'] && $answer['schema'] !== $schema;

            if ($answer['allowed'] === false && ! $isPassedOver) {
                $finding = $this->finding($context, $role, $requirement, $requirement->class, $answer);

                // Two requirements can come down to one missing right: a table a migration creates and
                // an index it then builds on it both land in one schema. That is one sentence to act on.
                $findings[$finding->message] = $finding;
            }
        }

        // A privilege that is missing for certain decides the run, whatever else stayed unanswered:
        // the migration stops at that statement either way, and an undetermined answer can be
        // waived where a missing privilege must not be. What stayed unanswered is reported once
        // the missing privilege is granted.
        if ($findings !== []) {
            return CheckResult::fail(self::ID, array_values($findings));
        }

        return $unanswered === []
            ? CheckResult::pass(self::ID)
            : CheckResult::undetermined(self::ID, UndeterminedReason::PrivilegeCheckIncomplete, implode('; ', $unanswered));
    }

    /**
     * Whether the role owns the named schema — `pg_namespace.nspowner`, with inheritance.
     *
     * `pg_has_role(…, 'USAGE')` and not `'MEMBER'`, which is the same distinction the object case
     * makes and for the same measured reason: `MEMBER` answers whether the role could `SET ROLE` to
     * the owner, `USAGE` whether it holds the owner's privileges right now. A role that inherits
     * ownership answers true to the second and false to the first, so asking for `MEMBER` here would
     * fail a deploy that PostgreSQL itself would have allowed.
     *
     * ## Why this is not the object query with a different catalog
     *
     * It is the same SHAPE and a different question, and keeping them apart is what makes the
     * report actionable. `CREATE` **inside** a schema is a GRANT — `has_schema_privilege(…,
     * 'CREATE')`, which {@see self::mayCreateInSchema()} asks. `ALTER` or `DROP` **of** the schema is
     * OWNERSHIP, which no grant produces. Reported the wrong way round, a reader is sent to hand out a
     * privilege that would change nothing.
     */
    #[RawSql(reason: 'reads pg_namespace.nspowner through pg_has_role; a schema owner has no other representation, and reimplementing role inheritance would be a second opinion about the server own rules')]
    private function ownsSchema(PreflightContext $context, string $role, string $schema): bool
    {
        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            // Split as the server splits an identifier, so a name that needs its quotes is found.
            'select pg_catalog.pg_has_role(?, n.nspowner, \'USAGE\') as allowed from pg_namespace n'
                .' where n.nspname = (pg_catalog.parse_ident(?))[1]',
            [$role, $schema],
        ))[0] ?? null;

        // No row means the schema is not there. That is not a refusal and must not read as one:
        // a migration set may create the schema before dropping it, and a run that has not created
        // it yet names one the catalog cannot see. Raising leaves the caller to report it unanswered,
        // which is the same treatment the object case gives a vanished relation.
        if (! is_object($row)) {
            throw new PreflightStateUnreadable(sprintf(
                'the schema `%s` is not in this database, so whether the role owns it cannot be '
                .'answered — which is not the same as the role being refused.',
                $schema,
            ));
        }

        return ($row->allowed ?? false) === true;
    }

    /**
     * Whether the role may create something in the named schema, and the schema as the catalog spells it.
     *
     * A schema that is not there yet is taken for one the run creates and keeps. `CREATE SCHEMA` takes `CREATE`
     * on the database, and the role that ran it owns the schema afterwards, so the question goes to the
     * database and `schema` is null. A schema the run gives away and goes on after is left open by
     * {@see CreatedByTheRun} beside this answer, so the answer alone does not pass the run.
     *
     * @return array{allowed: bool, atSchema: bool, schema: string|null}
     */
    #[RawSql(reason: 'asks has_schema_privilege() and has_database_privilege(); a grant reaches a role through its memberships, which only the server resolves')]
    private function mayCreateInSchema(PreflightContext $context, string $role, string $schema): array
    {
        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            'select n.nspname::pg_catalog.text as schema, case when n.oid is null'
            .' then pg_catalog.has_database_privilege(?, pg_catalog.current_database(), \'CREATE\')'
            .' else pg_catalog.has_schema_privilege(?, n.oid, \'CREATE\') end as allowed'
            .' from (select (pg_catalog.parse_ident(?))[1] as spelled) named'
            .' left join pg_catalog.pg_namespace n on n.nspname = named.spelled',
            [$role, $role, $schema],
        ))[0] ?? null;

        $found = is_object($row) ? $row->schema ?? null : null;

        return [
            'allowed' => is_object($row) && ($row->allowed ?? false) === true,
            'atSchema' => false,
            'schema' => is_string($found) ? $found : null,
        ];
    }

    /**
     * The object of the name, as its oid, or null when it is not there yet.
     *
     * The name is resolved on the search path the reading connection was opened with. Where the migrations
     * connect with the same one, a bare name, a name that needs its quotes and the type of an argument mean
     * here what they mean there. Only this lookup runs on that path: the read ends with it, and every
     * question about the object is asked on the pinned one.
     *
     * A name without argument types finds no routine where several share it, which is not the same as none
     * being there, so that case raises and the caller reports it unanswered. An argument type the server
     * does not know raises up to PostgreSQL 15; from 16 on such a routine counts as one that is not there.
     */
    #[RawSql(reason: 'resolves a name through to_regclass(), to_regtype(), to_regproc() or to_regprocedure(); which object a name means on a search path is the server own answer and has no other representation')]
    private function find(PreflightContext $context, string $name, SchemaObjectType $type): ?int
    {
        $isRoutine = $type === SchemaObjectType::Routine;
        $withArguments = str_contains($name, '(');

        $lookup = match (true) {
            $type === SchemaObjectType::Type => 'select pg_catalog.to_regtype(?)::pg_catalog.oid::pg_catalog.int8 as oid',
            ! $isRoutine => 'select pg_catalog.to_regclass(?)::pg_catalog.oid::pg_catalog.int8 as oid',
            $withArguments => 'select pg_catalog.to_regprocedure(?)::pg_catalog.oid::pg_catalog.int8 as oid',
            default => 'select pg_catalog.to_regproc(?)::pg_catalog.oid::pg_catalog.int8 as oid',
        };

        $row = $context->session->read(static function (Connection $db) use ($lookup, $name): array {
            $db->statement(ApplicationSearchPath::applyStatement());

            return $db->select($lookup, [$name]);
        })[0] ?? null;

        $oid = is_object($row) ? $row->oid ?? null : null;

        if (is_numeric($oid)) {
            return (int) $oid;
        }

        if ($isRoutine && ! $withArguments && $this->severalRoutinesShare($context, $name)) {
            throw new PreflightStateUnreadable(sprintf(
                'several routines are called `%s`, so whether the role owns the one the statement means '
                .'cannot be answered. Such a name is written with its argument types, `name(integer)`.',
                $name,
            ));
        }

        return null;
    }

    /**
     * The tables a `TRUNCATE` empties and the role lacks the right on: `TRUNCATE` where `CASCADE` leads
     * beyond the named ones, or the ownership `RESTART IDENTITY` asks for.
     *
     * @return list<string>
     */
    private function deniedWithin(PreflightContext $context, string $role, TruncateReach $reach, ?PrivilegeClass $class): array
    {
        return $class === PrivilegeClass::Truncate
            ? TruncatedTables::withoutTruncate($context->session, $role, $reach)
            : TruncatedTables::withSequencesOfOthers($context->session, $role, $reach);
    }

    /**
     * Whether a routine carries the name although the name found none, which leaves one reason: several
     * share it.
     */
    #[RawSql(reason: 'reads pg_proc through parse_ident(); whether a routine of a name is there at all has no other representation')]
    private function severalRoutinesShare(PreflightContext $context, string $routine): bool
    {
        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            'select '.ApplicationSearchPath::routineExists().' as shared',
            [$routine],
        ))[0] ?? null;

        return is_object($row) && ($row->shared ?? false) === true;
    }

    /**
     * Whether the role may create the named extension: it is installed already, so the statement
     * needs nothing, the role is a superuser, or the extension is trusted and the role holds CREATE
     * on the database. A name quoted in the migration is asked about without its quotes.
     */
    #[RawSql(reason: 'reads pg_extension, pg_roles and pg_available_extension_versions and asks has_database_privilege(); whether an extension is trusted and who may create it have no other representation')]
    private function mayCreateExtension(PreflightContext $context, string $role, string $extension): bool
    {
        $name = preg_match('/^"(.*)"$/sD', $extension, $quoted) === 1 ? str_replace('""', '"', $quoted[1]) : $extension;

        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            'select exists (select 1 from pg_catalog.pg_extension where extname = ?)'
            .' or coalesce((select rolsuper from pg_catalog.pg_roles where rolname = ?), false)'
            .' or (coalesce((select pg_catalog.bool_or(trusted) from pg_catalog.pg_available_extension_versions where name = ?), false)'
            .' and pg_catalog.has_database_privilege(?, pg_catalog.current_database(), \'CREATE\')) as allowed',
            [$name, $role, $name, $role],
        ))[0] ?? null;

        return is_object($row) && ($row->allowed ?? false) === true;
    }

    /**
     * What the role may do with the database the migrations run in, or with the one a declaration names, and that
     * database as the server spells it.
     *
     * @return array{allowed: bool, atSchema: bool, schema: string|null, database: string}
     */
    #[RawSql(reason: 'asks has_database_privilege() and pg_has_role() about a database; a grant and a membership reach a role through other roles, which only the server resolves')]
    private function onTheDatabase(PreflightContext $context, string $role, PrivilegeRequirement $requirement): array
    {
        $question = match ($requirement->class) {
            PrivilegeClass::Create => 'pg_catalog.has_database_privilege(?, d.oid, \'CREATE\')',
            PrivilegeClass::Temporary => 'pg_catalog.has_database_privilege(?, d.oid, \'TEMPORARY\')',
            default => 'pg_catalog.pg_has_role(?, d.datdba, \'USAGE\')',
        };

        [$name, $bindings] = $requirement->objectType === SchemaObjectType::Database && $requirement->object !== PrivilegeRequirement::DATABASE
            ? ['(pg_catalog.parse_ident(?))[1]', [$role, $requirement->object]]
            : ['pg_catalog.current_database()', [$role]];

        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            'select '.$question.' as allowed, d.datname::pg_catalog.text as database from pg_catalog.pg_database d where d.datname = '.$name,
            $bindings,
        ))[0] ?? null;

        $database = is_object($row) ? $row->database ?? null : null;

        if (! is_object($row) || ! is_string($database)) {
            throw new PreflightStateUnreadable(sprintf('the server has no database `%s`, so whether the role has the right on it cannot be answered', $requirement->object));
        }

        return ['allowed' => ($row->allowed ?? false) === true, 'atSchema' => false, 'schema' => null, 'database' => $database];
    }

    /**
     * Whether the role may act as another one, with `SET ROLE` or by making it the owner of what it creates.
     */
    #[RawSql(reason: 'asks pg_has_role() whether one role may act as another; a membership reaches a role through other roles, which only the server resolves')]
    private function mayActAs(PreflightContext $context, string $role, string $other): bool
    {
        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            'select pg_catalog.pg_has_role(?, r.oid, \'SET\') as allowed from pg_catalog.pg_roles r where r.rolname = (pg_catalog.parse_ident(?))[1]',
            [$role, $other],
        ))[0] ?? null;

        // No refusal: an earlier migration of the run may create that role.
        if (! is_object($row)) {
            throw new PreflightStateUnreadable(sprintf('the server does not know the role `%s` yet, so whether the migration role may act as it was not established', $other));
        }

        return ($row->allowed ?? false) === true;
    }

    /**
     * Whether this server knows the role at all.
     *
     * `pg_roles` rather than `pg_authid`: the former is readable by any connected role, the latter
     * needs superuser. A preflight that could only answer this question as a superuser would answer
     * it for nobody.
     */
    #[RawSql(reason: 'reads pg_roles to establish that the migration role exists at all; a role name has no other representation, and every privilege function raises identically without it')]
    private function roleExists(PreflightContext $context, string $role): bool
    {
        return $context->session->read(static fn (Connection $db): array => $db->select(
            'select 1 from pg_roles where rolname = ?',
            [$role],
        )) !== [];
    }

    /**
     * Whether the role may do this, asked of the server rather than reasoned about here, and where
     * the question went.
     *
     * A suggestion has to name what was asked: `CREATE` is granted on the schema a name lands in,
     * never on the name, and an object that does not exist yet is judged at that schema whatever
     * its class. `schema` is the schema the server resolved for that question, and null when the
     * application's search path names none that exists. `relations` are the tables or the sequences the
     * right is missing on where the statement does not name them, `change` is what the server said about the
     * two roles of a change of owner, and `database` is the one the right is needed on.
     *
     * @return array{allowed: bool, atSchema: bool, schema: string|null, relations?: list<string>, change?: OwnerChange, database?: string}
     */
    #[RawSql(reason: 'asks pg_catalog.has_table_privilege() and friends -- server functions that answer the exact question a preflight has, without the reader having to reimplement ACL resolution')]
    private function isAllowed(PreflightContext $context, string $role, PrivilegeRequirement $requirement): array
    {
        // A SCHEMA is asked about in the schema catalog, and everything below this line would ask
        // the wrong one. `to_regclass` resolves RELATIONS, so it answers null for a schema that
        // exists — which would route a `DROP SCHEMA` into the CREATE arm and certify a permission
        // nobody checked. `pg_class` has no row for it either, so the ownership arm would come back
        // empty and be reported as a race.
        //
        // Ownership is the right question here for the same reason it is for `ALTER TABLE`:
        // `DROP SCHEMA` cannot be granted on PostgreSQL. It needs membership in the owning role.
        // Creating something in the schema can be granted, and a block that does so declares `Create`.
        // Creating the schema itself takes a right on the database, and so does creating an object of the session.
        if ($requirement->isNew || $requirement->class === PrivilegeClass::Temporary || $requirement->objectType === SchemaObjectType::Database) {
            return $this->onTheDatabase($context, $role, $requirement);
        }

        if ($requirement->objectType === SchemaObjectType::Schema) {
            return match (true) {
                $requirement->class === PrivilegeClass::Create => $this->mayCreateInSchema($context, $role, $requirement->object),
                $requirement->newOwner !== null => $this->mayHandOver($context, $role, $requirement, $requirement->newOwner, null),
                default => ['allowed' => $this->ownsSchema($context, $role, $requirement->object), 'atSchema' => false, 'schema' => null],
            };
        }

        // A role is in no schema either. The one right a statement needs on it is to act as it.
        if ($requirement->objectType === SchemaObjectType::Role) {
            return ['allowed' => $this->mayActAs($context, $role, $requirement->object), 'atSchema' => false, 'schema' => null];
        }

        // `VACUUM` and `ANALYZE` pass over a table the role may not maintain, so nothing is missing. Whether the
        // role may use the schema of the name is asked for every name.
        if ($requirement->isLeftOut) {
            return ['allowed' => true, 'atSchema' => false, 'schema' => null];
        }

        // An extension is no relation and lands in no schema a privilege could be asked of, so it is
        // asked of the database, the way PostgreSQL decides it.
        if ($requirement->objectType === SchemaObjectType::Extension) {
            return ['allowed' => $this->mayCreateExtension($context, $role, $requirement->object), 'atSchema' => false, 'schema' => null];
        }

        // Which tables a `TRUNCATE` empties is in the catalog, so the answer is the list of those the role
        // lacks the right on.
        if ($requirement->reach instanceof TruncateReach) {
            $tables = $this->deniedWithin($context, $role, $requirement->reach, $requirement->class);

            return ['allowed' => $tables === [], 'atSchema' => false, 'schema' => null, 'relations' => $tables];
        }

        // Which sequence fills a column is in the catalog as well. A table that is not there yet belongs to the
        // role that creates it, and so do its sequences.
        if ($requirement->givenColumns !== null) {
            $table = $this->find($context, $requirement->object, $requirement->objectType);
            $sequences = $table === null ? [] : DefaultSequences::withoutUsage($context->session, $role, $table, $requirement->givenColumns);

            return ['allowed' => $sequences === [], 'atSchema' => false, 'schema' => null, 'relations' => $sequences];
        }

        // So are the partitions of a table and the tables that inherit from it. One that is not there yet has none.
        if ($requirement->below instanceof DescendantReach) {
            $table = $this->find($context, $requirement->object, $requirement->objectType);
            $tables = $table === null ? [] : TablesBelow::withoutRight($context->session, $role, $table, $requirement->class, $requirement->below);

            return ['allowed' => $tables === [], 'atSchema' => false, 'schema' => null, 'relations' => $tables];
        }

        // What a statement creates is asked about at the schema it lands in. So is an object that is not
        // there: on a first deploy every migration is pending, an earlier one creates it, and the role
        // that creates it owns it afterwards. The schema of an object that is there is that object's own,
        // so the object is looked up first.
        $oid = $requirement->class === PrivilegeClass::Create && ! $requirement->onItsSchema ? null : $this->find($context, $requirement->object, $requirement->objectType);

        // Nothing is there that the statement could replace, and what creating it takes is a question of its own.
        if ($requirement->replaces && $oid === null) {
            return ['allowed' => true, 'atSchema' => false, 'schema' => null];
        }

        if ($requirement->newOwner !== null && $oid !== null) {
            return $this->mayHandOver($context, $role, $requirement, $requirement->newOwner, $oid);
        }

        [$sql, $bindings] = match (true) {
            $oid !== null => $this->questionAbout($oid, $role, $requirement),
            // The server looks into that schema first and ends the statement where the name is taken.
            $requirement->unlessThere => [
                'select pg_catalog.has_schema_privilege(?, '.ApplicationSearchPath::landingSchema().', \'CREATE\')'
                .' or exists (select 1 from pg_catalog.pg_class o join pg_catalog.pg_namespace n on n.oid = o.relnamespace,'
                .' pg_catalog.parse_ident(?) as ident(parts)'
                .' where o.relname = ident.parts[pg_catalog.array_length(ident.parts, 1)] and n.nspname = '.ApplicationSearchPath::landingSchema().') as allowed, '
                .ApplicationSearchPath::landingSchema().' as schema',
                [$role, $requirement->object, $requirement->object, $requirement->object, $requirement->object],
            ],
            default => [
                'select pg_catalog.has_schema_privilege(?, '.ApplicationSearchPath::landingSchema().', \'CREATE\') as allowed, '
                .ApplicationSearchPath::landingSchema().' as schema',
                [$role, $requirement->object, $requirement->object],
            ],
        };

        $row = $context->session->read(
            static fn (Connection $db): array => $db->select($sql, $bindings),
        )[0] ?? null;

        // No row means the object vanished between the two reads, which is a race rather than a
        // refusal. Answering `true` would certify a permission nobody checked, so it raises and the
        // caller reports it as unanswered.
        //
        // One sentence for every question about an object that is there: each of them reads the row in
        // the catalog that names the object's owner, and that row is gone. The question at the schema
        // reads no such row and always answers.
        if (! is_object($row)) {
            throw new PreflightStateUnreadable(
                UndeterminedReason::OwnershipUnreadable->value.': the catalog named no owner for '
                    .$requirement->object.', so nothing was established',
            );
        }

        $resolved = $row->schema ?? null;
        $maintained = $row->maintained ?? null;
        $answer = [
            'allowed' => ($row->allowed ?? false) === true,
            'atSchema' => $oid === null,
            'schema' => is_string($resolved) ? $resolved : null,
        ];

        if (is_string($maintained)) {
            $answer['relations'] = [$maintained];
        }

        // A role that may not create the object has nothing to hand over, and that is the right to name first.
        return $requirement->newOwner === null || ! $answer['allowed']
            ? $answer
            : $this->mayHandOver($context, $role, $requirement, $requirement->newOwner, null);
    }

    /**
     * Whether the role may make another one the owner of the object. Nothing is asked where the object belongs to
     * that one already, apart from owning a sequence or a view, which the server asks for first. Where it does not
     * belong to that one, owning it comes first.
     *
     * @return array{allowed: bool, atSchema: bool, schema: string|null, change?: OwnerChange}
     */
    private function mayHandOver(PreflightContext $context, string $role, PrivilegeRequirement $requirement, string $newOwner, ?int $oid): array
    {
        $change = OwnerChange::read($context->session, $role, $requirement, $newOwner, $oid);

        return match (true) {
            $change->isDone && ($change->isOwned || ! OwnerChange::asksForTheOwnerFirst($requirement->objectType)) => ['allowed' => true, 'atSchema' => false, 'schema' => null],
            $change->isOwned => [
                'allowed' => $change->mayTakeOn && $change->mayCreate,
                'atSchema' => false,
                'schema' => $change->schema,
                'change' => $change,
            ],
            default => ['allowed' => false, 'atSchema' => false, 'schema' => null],
        };
    }

    /**
     * The question that decides whether the role may do this to an object that is there, with its
     * bindings. Each reads the object's own row, by the oid {@see self::find()} returned.
     *
     * @return array{literal-string, list<int|string>}
     */
    private function questionAbout(int $oid, string $role, PrivilegeRequirement $requirement): array
    {
        $from = ' from '.ObjectCatalog::rowsOf($requirement->objectType).' o join pg_catalog.pg_namespace n on n.oid = o.namespace where o.oid = ?';
        $owns = 'pg_catalog.pg_has_role(?, o.owner, \'USAGE\')';

        // The schema the object is in, which need not be the one a new name would land in.
        if ($requirement->onItsSchema) {
            return ['select pg_catalog.has_schema_privilege(?, n.oid, \'CREATE\') as allowed, n.nspname::pg_catalog.text as schema'.$from, [$role, $oid]];
        }

        // A bare name is created in the first schema of the path, while the lookup finds one of that name in any
        // of them. One that is in another schema is not replaced.
        if ($requirement->replaces) {
            return ['select n.nspname is distinct from '.ApplicationSearchPath::landingSchema().' or '.$owns.' as allowed'.$from, [$requirement->object, $role, $oid]];
        }

        // Neither a routine nor a type is a relation, and no grant lets a role change one. That takes its owner,
        // which is also what a DO block that alters a function declares. The owner of its schema may drop it as
        // well, as with a table.
        if (in_array($requirement->objectType, [SchemaObjectType::Routine, SchemaObjectType::Type], true)) {
            return $requirement->class === PrivilegeClass::Drop
                ? ['select '.$owns.' or pg_catalog.pg_has_role(?, n.nspowner, \'USAGE\') as allowed'.$from, [$role, $role, $oid]]
                : ['select '.$owns.' as allowed'.$from, [$role, $oid]];
        }

        // Nobody holds the right to maintain an index. The server asks for the one on its table.
        if ($requirement->class === PrivilegeClass::Maintain && $requirement->objectType === SchemaObjectType::Index) {
            return [
                'select pg_catalog.has_table_privilege(?, i.indrelid, \'MAINTAIN\') as allowed, i.indrelid::pg_catalog.regclass::pg_catalog.text as maintained'
                .' from pg_catalog.pg_index i where i.indexrelid = ?',
                [$role, $oid],
            ];
        }

        // Grants rather than ownership: the table's owner holds them, and another role can be given them, so
        // `has_table_privilege` answers both. The owner of the schema holds none of them, though it may drop
        // the table.
        $grant = match ($requirement->class) {
            PrivilegeClass::Select => 'SELECT',
            PrivilegeClass::Insert => 'INSERT',
            PrivilegeClass::Update => 'UPDATE',
            PrivilegeClass::Delete => 'DELETE',
            PrivilegeClass::Truncate => 'TRUNCATE',
            PrivilegeClass::References => 'REFERENCES',
            PrivilegeClass::Trigger => 'TRIGGER',
            PrivilegeClass::Maintain => 'MAINTAIN',
            default => null,
        };

        if ($grant !== null) {
            return [
                'select pg_catalog.has_table_privilege(?, c.oid, \''.$grant.'\') as allowed from pg_catalog.pg_class c where c.oid = ?',
                [$role, $oid],
            ];
        }

        return match ($requirement->class) {
            // A declaration that says rows are written and not which way.
            PrivilegeClass::Write => [
                'select pg_catalog.has_table_privilege(?, c.oid, \'INSERT\') and pg_catalog.has_table_privilege(?, c.oid, \'UPDATE\') as allowed'
                .' from pg_catalog.pg_class c where c.oid = ?',
                [$role, $role, $oid],
            ],
            // DROP is not grantable on PostgreSQL either, but ownership of the TABLE is not the only
            // thing that permits it — the SCHEMA owner may drop a table inside their schema whoever
            // created it. `DROP TABLE`'s own description says so: "only the table owner, the schema
            // owner, and superuser can drop a table."
            //
            // The schema owner counts as well as the table owner. Asking only about `relowner`
            // would refuse a migration role that owns the schema while another role created the
            // tables, with `OWNERSHIP_MISSING` at Critical, and send it to `ALTER TABLE … OWNER TO`
            // — an ownership transfer it does not need. Measured on 18.0: with the table owned by one
            // role and the schema by another, `relowner` alone answers `false`, this answers `true`,
            // and the server accepts the DROP.
            //
            // The ownership question below stays with the table owner, and the same measurement
            // settles that: `ALTER TABLE … ADD COLUMN` by the schema owner is refused with "must be
            // owner of table". The two classes are kept apart so a project is told which of them it is
            // short of, and they ask different questions.
            PrivilegeClass::Drop => [
                'select pg_catalog.pg_has_role(?, c.relowner, \'USAGE\') or pg_catalog.pg_has_role(?, n.nspowner, \'USAGE\') as allowed'
                .' from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace where c.oid = ?',
                [$role, $role, $oid],
            ],
            // Not a privilege. `ALTER TABLE` requires OWNERSHIP, and no GRANT produces it — so
            // the question is membership in the owning role, which is what PostgreSQL itself
            // checks before it allows the statement.
            default => [
                'select pg_catalog.pg_has_role(?, c.relowner, \'USAGE\') as allowed from pg_catalog.pg_class c where c.oid = ?',
                [$role, $oid],
            ],
        };
    }

    /**
     * @param  PrivilegeClass  $class  passed in rather than re-read off the requirement: the caller's
     *                                 `isDerived()` guard is what makes it non-null, and an
     *                                 `instanceof` repeated here would carry an arm nothing can
     *                                 enter — untestable, unable to go red, and load-bearing for
     *                                 exactly the message a reader acts on
     * @param  array{allowed: bool, atSchema: bool, schema: string|null, relations?: list<string>, change?: OwnerChange, database?: string}  $answer  where the question went
     */
    private function finding(PreflightContext $context, string $role, PrivilegeRequirement $requirement, PrivilegeClass $class, array $answer): Finding
    {
        // Ownership and a missing grant are different findings, and telling them apart is the
        // expensive distinction: a role can hold every grant on a table and still not be able to
        // ALTER it. One id for both would let somebody read "missing privilege", run the GRANT it
        // names, and watch the next deploy fail identically.
        //
        // An object asked about at its schema is one the run creates. What it needs there is CREATE,
        // which a grant gives, whatever a later statement does to it: the role that creates it owns it
        // afterwards. `Alter` is ownership here, because PostgreSQL has no privilege of that name.
        //
        // A change of owner is asked about once the role owns the object, and grants give what it needs then. So
        // does a membership the right to act as another role.
        $change = $answer['change'] ?? null;
        $ownership = ! $answer['atSchema'] && ! $change instanceof OwnerChange && $requirement->objectType !== SchemaObjectType::Role && in_array(
            $class,
            [PrivilegeClass::Ownership, PrivilegeClass::Alter, PrivilegeClass::Drop, PrivilegeClass::Index],
            true,
        );

        // The role as a statement names it. It comes from the configuration, and unquoted a name
        // like `app-migrator` does not parse while `AppMigrator` folds to `appmigrator`, another role
        // or none. Quoted, the suggestion can only reach the role the check asked about.
        $grantee = QuotedIdentifier::of('"', $role);

        // The tables or the sequences the statement does not name and the right is missing on, spelled by the server.
        $relations = $answer['relations'] ?? [];

        // The database the right is needed on, spelled by the server.
        $database = $answer['database'] ?? null;

        // What `ALTER … OWNER TO` and `DROP` call an object that is no table. `ROUTINE` covers a function and a
        // procedure alike, and `TYPE` a domain as well. Every question about one of these is about its owner, while
        // a right on a view or a sequence can be granted.
        $word = match (true) {
            $requirement->objectType === SchemaObjectType::Routine => 'ROUTINE',
            $requirement->objectType === SchemaObjectType::Type => 'TYPE',
            $ownership && $requirement->objectType === SchemaObjectType::View => 'VIEW',
            $ownership && $requirement->objectType === SchemaObjectType::MaterializedView => 'MATERIALIZED VIEW',
            $ownership && $requirement->objectType === SchemaObjectType::Sequence => 'SEQUENCE',
            default => null,
        };

        // The two ownership cases need different sentences. `DROP TABLE` accepts the schema owner
        // as well as the table owner — measured on 18.0 — so telling a schema owner they "must own
        // the table" would be advice for a transfer they do not need.
        // `ALTER TABLE` really does need the table, and the same measurement shows it: the schema
        // owner is refused with "must be owner of table".
        $needs = match (true) {
            $change instanceof OwnerChange => sprintf(
                'cannot make `%s` the owner of `%s`, which takes more than owning it: %s',
                $change->newOwner,
                $requirement->object,
                implode(', and ', $change->missing($role)),
            ),
            $database !== null => $this->neededOnTheDatabase($database, $class, $role, $grantee),
            $requirement->objectType === SchemaObjectType::Role => sprintf(
                'has to be able to act as the role `%s`, because a statement makes that one the owner of what it '
                .'creates — `GRANT %s TO %s WITH SET TRUE`',
                $requirement->object,
                $requirement->object,
                $grantee,
            ),
            // An index has no owner of its own to grant from, so the advice names the table.
            $class === PrivilegeClass::Maintain && $relations !== [] => sprintf(
                'needs MAINTAIN on `%s`, the table `%s` belongs to — `GRANT MAINTAIN ON %s TO %s`',
                $relations[0],
                $requirement->object,
                $relations[0],
                $grantee,
            ),
            $requirement->objectType === SchemaObjectType::Extension => sprintf(
                'may not create the extension `%s`: PostgreSQL lets a role create a trusted extension '
                .'with CREATE on the database, `GRANT CREATE ON DATABASE <database> TO %s`, and asks a '
                .'superuser for any other one, so have one install it before the deploy',
                $requirement->object,
                $grantee,
            ),
            // Asked at the schema, so granted there. `GRANT CREATE ON <table>` names a relation,
            // and for a table the migration is about to create there is none.
            $answer['atSchema'] && $answer['schema'] !== null => sprintf(
                'needs CREATE on the schema `%s` that `%s` is created in — `GRANT CREATE ON SCHEMA %s TO %s`',
                $answer['schema'],
                $requirement->object,
                QuotedIdentifier::of('"', $answer['schema']),
                $grantee,
            ),
            // The server answered the CREATE question about no schema at all, because none on the
            // application's search path exists. A grant cannot fix that, so none is suggested.
            $answer['atSchema'] => sprintf(
                'needs CREATE on the schema `%s` is created in, and the search path of the connection '
                .'names no schema that exists — set its `search_path`, or qualify the name',
                $requirement->object,
            ),
            // The migration names none of these tables, so the sentence does, and says how the statement gets
            // to them.
            $requirement->reach instanceof TruncateReach && $class === PrivilegeClass::Truncate => sprintf(
                'needs TRUNCATE on `%s` as well, because `TRUNCATE %s CASCADE` empties every table that '
                .'references an emptied one — `GRANT TRUNCATE ON %s TO %s`',
                implode('`, `', $relations),
                $requirement->object,
                implode(', ', $relations),
                $grantee,
            ),
            $requirement->givenColumns !== null => sprintf(
                'needs USAGE on `%s`, because an `INSERT` into `%s` that leaves a column out takes the next number '
                .'for it from there, and the right to insert does not bring that — `GRANT USAGE ON SEQUENCE %s TO %s`',
                implode('`, `', $relations),
                $requirement->object,
                implode(', ', $relations),
                $grantee,
            ),
            $requirement->reach instanceof TruncateReach => sprintf(
                'must own `%s`, because the `RESTART IDENTITY` of `TRUNCATE %s` starts the sequences of every '
                .'emptied table over, which PostgreSQL allows the owner of the table alone, and no `GRANT` '
                .'produces that. Either `%s`, make %s a member of the owning role, or leave '
                .'`RESTART IDENTITY` out',
                implode('`, `', $relations),
                $requirement->object,
                implode('; ', array_map(static fn (string $table): string => "ALTER TABLE {$table} OWNER TO {$grantee}", $relations)),
                $role,
            ),
            $requirement->below instanceof DescendantReach => $this->neededBelow($requirement, $class, $relations, $role, $grantee),
            // Before every question of ownership, because the object's owner gets this answer as well.
            $requirement->onItsSchema && $answer['schema'] !== null => sprintf(
                'needs CREATE on the schema `%s` that `%s` is in, because the migration puts a new name into it: '
                .'that of a renamed object, of an index or of a sequence. Owning `%s` does not bring that right — '
                .'`GRANT CREATE ON SCHEMA %s TO %s`',
                $answer['schema'],
                $requirement->object,
                $requirement->object,
                QuotedIdentifier::of('"', $answer['schema']),
                $grantee,
            ),
            // A routine or a view is handed over by naming it as one, as a schema is.
            $word !== null && $class === PrivilegeClass::Drop => sprintf(
                'must own the %s `%s` or the schema it lives in — `DROP %s` accepts either, and no `GRANT` '
                .'produces it. Either `ALTER %s %s OWNER TO %s`, make %s the owner of the schema, or '
                .'make %s a member of a role that is one of the two',
                strtolower($word),
                $requirement->object,
                $word,
                $word,
                $requirement->object,
                $grantee,
                $role,
                $role,
            ),
            // PostgreSQL refuses to hand on a sequence that belongs to a column. It goes with the table.
            $word === 'SEQUENCE' => sprintf(
                'must own the sequence `%s`, and ownership cannot be granted — no `GRANT` produces it. One that '
                .'belongs to a column is handed over with its table, `ALTER TABLE <table> OWNER TO %s`, and any '
                .'other one with `ALTER SEQUENCE %s OWNER TO %s`. Or make %s a member of the role that owns it',
                $requirement->object,
                $grantee,
                $requirement->object,
                $grantee,
                $role,
            ),
            $word !== null => sprintf(
                'must own the %s `%s`, and ownership cannot be granted — no `GRANT` produces it. '
                .'Either `ALTER %s %s OWNER TO %s`, or make %s a member of the role that owns it',
                strtolower($word),
                $requirement->object,
                $word,
                $requirement->object,
                $grantee,
                $role,
            ),
            $requirement->objectType === SchemaObjectType::Schema && $class === PrivilegeClass::Create => $answer['schema'] === null
                ? sprintf(
                    'needs CREATE on the database, because the schema `%s` is not there yet and creating one takes that — '
                    .'`GRANT CREATE ON DATABASE <database> TO %s`',
                    $requirement->object,
                    $grantee,
                )
                : sprintf(
                    'needs CREATE on the schema `%s` — `GRANT CREATE ON SCHEMA %s TO %s`',
                    $answer['schema'],
                    QuotedIdentifier::of('"', $answer['schema']),
                    $grantee,
                ),
            // A schema is handed over by naming it as one: `ALTER TABLE` on a schema name finds no
            // relation, measured on 18 as `relation "app_ns" does not exist`.
            $requirement->objectType === SchemaObjectType::Schema => sprintf(
                'must own the schema `%s`, and ownership cannot be granted — no `GRANT` produces it. '
                .'Either `ALTER SCHEMA %s OWNER TO %s`, or make %s a member of the role that owns it',
                $requirement->object,
                $requirement->object,
                $grantee,
                $role,
            ),
            // An index belongs to the owner of its table, and `ALTER INDEX … OWNER TO` hands nothing over,
            // so the advice names the table. `DROP INDEX` takes the owner of the schema as well.
            $requirement->objectType === SchemaObjectType::Index && $class === PrivilegeClass::Drop => sprintf(
                'must own the table that `%s` belongs to or the schema it lives in — `DROP INDEX` accepts either, '
                .'and no `GRANT` produces it. Either hand that table to %s with `ALTER TABLE <table> OWNER TO %s`, '
                .'make %s the owner of the schema, or make %s a member of a role that is one of the two',
                $requirement->object,
                $role,
                $grantee,
                $role,
                $role,
            ),
            $requirement->objectType === SchemaObjectType::Index && $ownership => sprintf(
                'must own the table that `%s` belongs to — `ALTER INDEX` requires the owner of the index, '
                .'which is the owner of its table, and no `GRANT` produces it. Either hand that table to '
                .'%s with `ALTER TABLE <table> OWNER TO %s`, or make %s a member of the role that owns it',
                $requirement->object,
                $grantee,
                $grantee,
                $role,
            ),
            // `CREATE INDEX` needs the TABLE's owner. Measured on 18: a role with every grant on the
            // table and CREATE in its schema is refused with `must be owner of table`.
            $class === PrivilegeClass::Index => sprintf(
                'must own `%s` to build an index on it — `CREATE INDEX` requires the table\'s owner, '
                .'and no `GRANT` produces it. Either `ALTER TABLE %s OWNER TO %s`, or make %s a member '
                .'of the role that owns it',
                $requirement->object,
                $requirement->object,
                $grantee,
                $role,
            ),
            $class === PrivilegeClass::Drop => sprintf(
                'must own `%s` or the schema it lives in — `DROP TABLE` accepts either, and no `GRANT` '
                .'produces it. Either `ALTER TABLE %s OWNER TO %s`, make %s the owner of the schema, or '
                .'make %s a member of a role that is one of the two',
                $requirement->object,
                $requirement->object,
                $grantee,
                $role,
                $role,
            ),
            $ownership => sprintf(
                'must own `%s`, and ownership cannot be granted — the statement requires the TABLE '
                .'itself, which owning the schema does not give, and no `GRANT` produces it. Either '
                .'`ALTER TABLE %s OWNER TO %s`, or make %s a member of the role that owns it',
                $requirement->object,
                $requirement->object,
                $grantee,
                $role,
            ),
            // The two privileges the check asked about. PostgreSQL has no privilege called WRITE.
            $class === PrivilegeClass::Write => sprintf(
                'needs INSERT and UPDATE on `%s` — `GRANT INSERT, UPDATE ON %s TO %s`',
                $requirement->object,
                $requirement->object,
                $grantee,
            ),
            default => sprintf(
                'needs %s on `%s` — `GRANT %s ON %s TO %s`',
                strtoupper($class->value),
                $requirement->object,
                strtoupper($class->value),
                $requirement->object,
                $grantee,
            ),
        };

        return $this->missing($context, $role, $needs, $requirement->object, $requirement->objectType, $ownership ? self::OWNERSHIP_ID : self::ID);
    }

    /**
     * What the role lacks on the database, as one sentence for every statement that asks for the same right.
     *
     * `IF NOT EXISTS` is named because PostgreSQL asks for the right before it looks whether the schema is there.
     */
    private function neededOnTheDatabase(string $database, PrivilegeClass $class, string $role, string $grantee): string
    {
        $named = QuotedIdentifier::of('"', $database);

        return match ($class) {
            PrivilegeClass::Create => sprintf(
                'needs CREATE on the database `%s`, which creating a schema takes, also with `IF NOT EXISTS` where it '
                .'is there already, and creating a publication as well — `GRANT CREATE ON DATABASE %s TO %s`',
                $database,
                $named,
                $grantee,
            ),
            PrivilegeClass::Temporary => sprintf(
                'needs TEMPORARY on the database `%s`, because a statement creates an object for its session alone — '
                .'`GRANT TEMPORARY ON DATABASE %s TO %s`',
                $database,
                $named,
                $grantee,
            ),
            default => sprintf(
                'must own the database `%s`, and ownership cannot be granted — no `GRANT` produces it. '
                .'Either `ALTER DATABASE %s OWNER TO %s`, or make %s a member of the role that owns it',
                $database,
                $named,
                $grantee,
                $role,
            ),
        };
    }

    /**
     * What the role lacks on the tables below the one a statement names.
     *
     * A partitioned table can have hundreds of partitions, so the sentence names the first few and counts the
     * rest, and the advice names one of them.
     *
     * @param  list<string>  $missing  the tables, or their schemas for the right to create
     */
    private function neededBelow(PrivilegeRequirement $requirement, PrivilegeClass $class, array $missing, string $role, string $grantee): string
    {
        $more = count($missing) - self::NAMED_BELOW;
        $named = '`'.implode('`, `', array_slice($missing, 0, self::NAMED_BELOW)).'`'.($more > 0 ? " and {$more} more" : '');
        $each = count($missing) === 1 ? $missing[0] : '<'.($class === PrivilegeClass::Create ? 'schema' : 'table').'>';
        $forEach = count($missing) === 1 ? '' : ' for each of them';

        return match ($class) {
            PrivilegeClass::Create => sprintf(
                'needs CREATE on %s, because an index on `%s` is built on every partition as well, in the '
                .'schema that one is in — `GRANT CREATE ON SCHEMA %s TO %s`%s',
                $named,
                $requirement->object,
                $each,
                $grantee,
                $forEach,
            ),
            PrivilegeClass::Trigger => sprintf(
                'needs TRIGGER on %s, because a row trigger on `%s` is put on every partition as well — '
                .'`GRANT TRIGGER ON %s TO %s`%s',
                $named,
                $requirement->object,
                $each,
                $grantee,
                $forEach,
            ),
            default => sprintf(
                'must own %s, because PostgreSQL carries this change of `%s` on to every partition of it and to every '
                .'table that inherits from it. Owning `%s` does not bring that, and no `GRANT` produces it. Either '
                .'`ALTER TABLE %s OWNER TO %s`%s, or make %s a member of the owning role',
                $named,
                $requirement->object,
                $requirement->object,
                $each,
                $grantee,
                $forEach,
                $role,
            ),
        };
    }

    /** The finding for a schema the role may not use, whatever it may do with the objects in it. */
    private function withoutUsage(PreflightContext $context, string $role, string $schema): Finding
    {
        return $this->missing($context, $role, sprintf(
            'needs USAGE on the schema `%s`, because pending statements name objects in it: PostgreSQL looks no name '
            .'up in a schema without that right, and owning the object does not bring it — `GRANT USAGE ON SCHEMA %s TO %s`',
            $schema,
            QuotedIdentifier::of('"', $schema),
            QuotedIdentifier::of('"', $role),
        ), $schema, SchemaObjectType::Schema, self::ID);
    }

    /** The finding that the role lacks what a pending statement needs, and what the run does then. */
    private function missing(PreflightContext $context, string $role, string $needs, string $object, SchemaObjectType $type, string $ruleId): Finding
    {
        return Finding::fail(
            ruleId: $ruleId,
            messagePrefix: DeployNotice::MESSAGE_PREFIX,
            message: sprintf(
                'The migration role `%s` %s. `migrate --force` will not fail at the start — it will '
                .'apply what it can and stop here, leaving the schema half-migrated while the '
                .'application is already deployed against the other half. That is the failure this '
                .'check exists to move from the deploy window to now.',
                $role,
                $needs,
            ),
            location: Location::inCatalog($context->driver, $context->connection, $object, $type),
            category: Category::Safety,
            level: Level::Capturable,
            stability: StabilityTier::Stable,
            documentationUrl: RuleDocumentationUrl::for($ruleId),
            context: new SubjectContext(driver: $context->driver, profile: $context->profile, strictTools: false),
            severity: Severity::Critical,
        )->withDowntimeClass(
            // `blocking`: the deploy stops halfway. Not `online` — the application is already live
            // against a schema that is only partly there.
            DowntimeClass::Blocking,
        );
    }
}
