<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Canonical\QuotedIdentifier;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Categories\Category;
use Pushery\SQLens\Contracts\PreflightCheck;
use Pushery\SQLens\Deploy\CheckResult;
use Pushery\SQLens\Deploy\Checks\PreflightStateUnreadable;
use Pushery\SQLens\Deploy\DeployNotice;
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

        $findings = [];
        $unanswered = [];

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

            if ($answer['allowed'] === false) {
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
     *
     * ## What it does not cover, said out loud
     *
     * `ALTER SCHEMA` does not reach here, because the grammar does not classify it — see
     * {@see StatementKind::DropSchema} for why that stayed out. The destructive sibling is the one
     * that is captured, which is the right half to have if only one is: a `DROP SCHEMA` the role
     * does not own fails a deploy and would have been irreversible had it succeeded.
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
     * A schema that is not there yet is one the run creates. `CREATE SCHEMA` takes `CREATE` on the
     * database, and the role that ran it owns the schema afterwards, so the question goes to the
     * database and `schema` is null.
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
    #[RawSql(reason: 'resolves a name through to_regclass(), to_regproc() or to_regprocedure(); which object a name means on a search path is the server own answer and has no other representation')]
    private function find(PreflightContext $context, string $name, SchemaObjectType $type): ?int
    {
        $isRoutine = $type === SchemaObjectType::Routine;
        $withArguments = str_contains($name, '(');

        $lookup = match (true) {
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
        $withDescendants = $this->present($context, $reach->withDescendants);
        $alone = $this->present($context, $reach->alone);

        return $class === PrivilegeClass::Truncate
            ? TruncatedTables::withoutTruncate($context->session, $role, $withDescendants, $alone)
            : TruncatedTables::withSequencesOfOthers($context->session, $role, $withDescendants, $alone, $reach->cascades);
    }

    /**
     * The oids of the tables that are there. One that is not is created by the run, so nothing descends from
     * it or references it before the run, and the role owns its sequences.
     *
     * @param  list<string>  $tables
     * @return list<int>
     */
    private function present(PreflightContext $context, array $tables): array
    {
        return array_values(array_filter(array_map(
            fn (string $table): ?int => $this->find($context, $table, SchemaObjectType::Table),
            $tables,
        )));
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
     * right is missing on where the statement does not name them, and `change` is what the server said
     * about the two roles of a change of owner.
     *
     * @return array{allowed: bool, atSchema: bool, schema: string|null, relations?: list<string>, change?: OwnerChange}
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
        if ($requirement->objectType === SchemaObjectType::Schema) {
            return $requirement->class === PrivilegeClass::Create
                ? $this->mayCreateInSchema($context, $role, $requirement->object)
                : ['allowed' => $this->ownsSchema($context, $role, $requirement->object), 'atSchema' => false, 'schema' => null];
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

        // What a statement creates is asked about at the schema it lands in. So is an object that is not
        // there: on a first deploy every migration is pending, an earlier one creates it, and the role
        // that creates it owns it afterwards. The schema of an object that is there is that object's own,
        // so the object is looked up first.
        $oid = $requirement->class === PrivilegeClass::Create && ! $requirement->onItsSchema ? null : $this->find($context, $requirement->object, $requirement->objectType);

        // Nothing is there that the statement could replace, and what creating it takes is a question of its own.
        if ($requirement->replaces && $oid === null) {
            return ['allowed' => true, 'atSchema' => false, 'schema' => null];
        }

        [$sql, $bindings] = $oid === null
            ? [
                'select pg_catalog.has_schema_privilege(?, '.ApplicationSearchPath::landingSchema().', \'CREATE\') as allowed, '
                .ApplicationSearchPath::landingSchema().' as schema',
                [$role, $requirement->object, $requirement->object],
            ]
            : $this->questionAbout($oid, $role, $requirement);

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
        $answer = [
            'allowed' => ($row->allowed ?? false) === true,
            'atSchema' => $oid === null,
            'schema' => is_string($resolved) ? $resolved : null,
        ];

        // A role that may not create the object has nothing to hand over, and that is the right to name first.
        if ($requirement->newOwner === null || ($oid === null && ! $answer['allowed'])) {
            return $answer;
        }

        $change = OwnerChange::read($context->session, $role, $requirement, $requirement->newOwner, $oid);

        return match (true) {
            $change->isDone => ['allowed' => true, 'atSchema' => false, 'schema' => null],
            $answer['allowed'] => [
                'allowed' => $change->mayTakeOn && $change->newOwnerMayCreate,
                'atSchema' => false,
                'schema' => $change->schema,
                'change' => $change,
            ],
            default => $answer,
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
        // The schema the object is in, which need not be the one a new name would land in.
        if ($requirement->onItsSchema) {
            return [
                'select pg_catalog.has_schema_privilege(?, n.oid, \'CREATE\') as allowed, n.nspname::pg_catalog.text as schema'
                .($requirement->objectType === SchemaObjectType::Routine
                    ? ' from pg_catalog.pg_proc o join pg_catalog.pg_namespace n on n.oid = o.pronamespace where o.oid = ?'
                    : ' from pg_catalog.pg_class o join pg_catalog.pg_namespace n on n.oid = o.relnamespace where o.oid = ?'),
                [$role, $oid],
            ];
        }

        // A bare name is created in the first schema of the path, while the lookup finds one of that name in any
        // of them. One that is in another schema is not replaced.
        if ($requirement->replaces) {
            return [
                'select n.nspname is distinct from '.ApplicationSearchPath::landingSchema().' or '
                .match ($requirement->objectType) {
                    SchemaObjectType::Routine => 'pg_catalog.pg_has_role(?, o.proowner, \'USAGE\') as allowed from pg_catalog.pg_proc o'
                        .' join pg_catalog.pg_namespace n on n.oid = o.pronamespace where o.oid = ?',
                    default => 'pg_catalog.pg_has_role(?, o.relowner, \'USAGE\') as allowed from pg_catalog.pg_class o'
                        .' join pg_catalog.pg_namespace n on n.oid = o.relnamespace where o.oid = ?',
                },
                [$requirement->object, $role, $oid],
            ];
        }

        // A routine is no relation, so its owner is read from `pg_proc`. Changing one needs its ownership,
        // which is also what a DO block that alters a function declares. The owner of its schema may drop
        // it as well, as with a table.
        if ($requirement->objectType === SchemaObjectType::Routine) {
            return $requirement->class === PrivilegeClass::Drop
                ? [
                    'select pg_catalog.pg_has_role(?, p.proowner, \'USAGE\') or pg_catalog.pg_has_role(?, n.nspowner, \'USAGE\') as allowed'
                    .' from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where p.oid = ?',
                    [$role, $role, $oid],
                ]
                : [
                    'select pg_catalog.pg_has_role(?, p.proowner, \'USAGE\') as allowed from pg_catalog.pg_proc p where p.oid = ?',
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
     * @param  array{allowed: bool, atSchema: bool, schema: string|null, relations?: list<string>, change?: OwnerChange}  $answer  where the question went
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
        // A change of owner is asked about once the role owns the object, and grants give what it needs then.
        $change = $answer['change'] ?? null;
        $ownership = ! $answer['atSchema'] && ! $change instanceof OwnerChange && in_array(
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

        // What `ALTER … OWNER TO` and `DROP` call an object that is no table. `ROUTINE` covers a function and a
        // procedure alike, and every question about one is about its owner, while a right on a view can be granted.
        $word = match (true) {
            $requirement->objectType === SchemaObjectType::Routine => 'ROUTINE',
            $ownership && $requirement->objectType === SchemaObjectType::View => 'VIEW',
            $ownership && $requirement->objectType === SchemaObjectType::MaterializedView => 'MATERIALIZED VIEW',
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

        return Finding::fail(
            ruleId: $ownership ? self::OWNERSHIP_ID : self::ID,
            messagePrefix: DeployNotice::MESSAGE_PREFIX,
            message: sprintf(
                'The migration role `%s` %s. `migrate --force` will not fail at the start — it will '
                .'apply what it can and stop here, leaving the schema half-migrated while the '
                .'application is already deployed against the other half. That is the failure this '
                .'check exists to move from the deploy window to now.',
                $role,
                $needs,
            ),
            location: Location::inCatalog($context->driver, $context->connection, $requirement->object, $requirement->objectType),
            category: Category::Safety,
            level: Level::Capturable,
            stability: StabilityTier::Stable,
            documentationUrl: RuleDocumentationUrl::for($ownership ? self::OWNERSHIP_ID : self::ID),
            context: new SubjectContext(driver: $context->driver, profile: $context->profile, strictTools: false),
            severity: Severity::Critical,
        )->withDowntimeClass(
            // `blocking`: the deploy stops halfway. Not `online` — the application is already live
            // against a schema that is only partly there.
            DowntimeClass::Blocking,
        );
    }
}
