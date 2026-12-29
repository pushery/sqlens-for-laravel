<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\QuotedIdentifier;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\Checks\PreflightStateUnreadable;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What PostgreSQL says about the two roles of a change of owner, beside who owns the object today.
 *
 * The role that runs the statement has to be able to take on the new owner with `SET ROLE`, which a membership
 * gives unless it was granted without that option, and the new owner needs `CREATE` on the schema the object is
 * in. With both, the role could as well drop the object and create it again as the new owner, and PostgreSQL
 * lets a change of owner do no more than that. A superuser runs the statement without either.
 *
 * A schema is in no other one, and there the right to create is asked of the role that runs the statement: `CREATE`
 * on the database. Creating the schema takes the same right, so it is not named a second time for one the run creates.
 *
 * A schema that is not there yet counts as the migration role's own here, which holds for one that the run creates
 * and keeps. Where the run gives such a schema away and goes on after that, or does not create it at all,
 * {@see CreatedByTheRun} adds an open question for it, so this answer alone does not pass the run.
 */
final readonly class OwnerChange
{
    private function __construct(
        /** The new owner as the server spells it. */
        public string $newOwner,
        /** The schema the object is in, or lands in where the run creates it. A schema stands for itself. */
        public string $schema,
        /** The database a schema is in, or null for any other object. */
        public ?string $database,
        /** Whether the object belongs to that role already. */
        public bool $isDone,
        /** Whether the object belongs to the migration role, as one does that the run creates. */
        public bool $isOwned,
        /** Whether the migration role may take on the new owner. */
        public bool $mayTakeOn,
        /** Whether the new owner may create in the schema, or the migration role in the database. */
        public bool $mayCreate,
    ) {}

    /**
     * @param  string  $newOwner  as the statement names it
     * @param  int|null  $oid  the object, or null for a schema, which is found by its name, and for an object the
     *                         run creates, which belongs to the migration role then
     */
    #[RawSql(reason: 'reads who owns an object and asks pg_has_role(), has_schema_privilege() and has_database_privilege() about two roles; a membership and a grant reach a role through other roles, which only the server resolves')]
    public static function read(ReaderSession $session, string $role, PrivilegeRequirement $requirement, string $newOwner, ?int $oid): self
    {
        $isSchema = $requirement->objectType === SchemaObjectType::Schema;

        [$object, $binding] = match (true) {
            $isSchema => [
                'select s.nspowner as owner, named.spelled as schema from (select (pg_catalog.parse_ident(?))[1] as spelled) named'
                .' left join pg_catalog.pg_namespace s on s.nspname = named.spelled',
                $requirement->object,
            ],
            $oid === null => [
                'select null::pg_catalog.oid as owner, '.ApplicationSearchPath::landingSchema().' as schema',
                $requirement->object,
            ],
            default => [
                'select c.owner, s.nspname::pg_catalog.text as schema from '.ObjectCatalog::rowsOf($requirement->objectType)
                .' c join pg_catalog.pg_namespace s on s.oid = c.namespace where c.oid = ?',
                $oid,
            ],
        };

        $mayCreate = $isSchema
            ? 'o.owner is null or pg_catalog.has_database_privilege(m.oid, pg_catalog.current_database(), \'CREATE\')'
            : 'm.rolsuper or pg_catalog.has_schema_privilege(n.oid, o.schema, \'CREATE\')';

        // The deploy connects as the migration role, so the session is that role as well.
        $identifier = self::namesTheRunningRole($newOwner) ? QuotedIdentifier::of('"', $role) : $newOwner;

        $row = $session->read(static fn (Connection $db): array => $db->select(
            'select n.rolname::pg_catalog.text as new_owner, o.schema, pg_catalog.current_database()::pg_catalog.text as database,'
            .' coalesce(o.owner = n.oid, false) as is_done,'
            .' o.owner is null or pg_catalog.pg_has_role(m.oid, o.owner, \'USAGE\') as is_owned,'
            .' pg_catalog.pg_has_role(m.oid, n.oid, \'SET\') as may_take_on, '.$mayCreate.' as may_create'
            .' from ('.$object.') o'
            .' join pg_catalog.pg_roles m on m.rolname = ?'
            .' join pg_catalog.pg_roles n on n.rolname = (pg_catalog.parse_ident(?))[1]',
            [$binding, $role, $identifier],
        ))[0] ?? null;

        $name = is_object($row) ? $row->new_owner ?? null : null;
        $schema = is_object($row) ? $row->schema ?? null : null;
        $database = is_object($row) ? $row->database ?? null : null;

        // No refusal: an earlier migration of the run may create the role.
        if (! is_object($row) || ! is_string($name) || ! is_string($schema)) {
            throw new PreflightStateUnreadable(sprintf(
                'the server does not know the new owner `%s` yet, or `%s` is gone since it was looked up, so whether the one may own the other was not established',
                $newOwner,
                $requirement->object,
            ));
        }

        return new self(
            newOwner: $name,
            schema: $schema,
            database: $isSchema && is_string($database) ? $database : null,
            isDone: ($row->is_done ?? false) === true,
            isOwned: ($row->is_owned ?? false) === true,
            mayTakeOn: ($row->may_take_on ?? false) === true,
            mayCreate: ($row->may_create ?? false) === true,
        );
    }

    /** Whether the new owner a statement names is the migration role, read as the server reads a name. */
    public static function isTheRole(string $newOwner, string $role): bool
    {
        if (self::namesTheRunningRole($newOwner)) {
            return true;
        }

        $canonicalization = new PgsqlCanonicalization;
        $name = Identifier::parse($newOwner, $canonicalization);

        return $name instanceof Identifier && $name->catalogName($canonicalization) === $role;
    }

    /**
     * Whether the server asks for the owner of an object of this type before it looks at the new one, so that handing
     * it to the role that has it already takes owning it as well. It does for a table too, where the ownership is a
     * requirement of its own.
     */
    public static function asksForTheOwnerFirst(SchemaObjectType $type): bool
    {
        return in_array($type, [SchemaObjectType::Sequence, SchemaObjectType::View, SchemaObjectType::MaterializedView], true);
    }

    /** Without quotes each of these words is the role that runs the statement, and a role of that name has to be quoted. */
    private static function namesTheRunningRole(string $newOwner): bool
    {
        return preg_match('/^(?:CURRENT_USER|CURRENT_ROLE|SESSION_USER)$/iD', $newOwner) === 1;
    }

    /**
     * What the change still takes, each with the grant that gives it.
     *
     * The option stands in the grant because granting a membership again changes only the options it names.
     *
     * @return list<string>
     */
    public function missing(string $role): array
    {
        $newOwner = QuotedIdentifier::of('"', $this->newOwner);
        $grantee = QuotedIdentifier::of('"', $role);

        return [
            ...$this->mayTakeOn ? [] : [sprintf(
                'it has to be able to take on that role — `GRANT %s TO %s WITH SET TRUE`',
                $newOwner,
                $grantee,
            )],
            ...match (true) {
                $this->mayCreate => [],
                $this->database !== null => [sprintf(
                    'it needs CREATE on the database `%s` — `GRANT CREATE ON DATABASE %s TO %s`',
                    $this->database,
                    QuotedIdentifier::of('"', $this->database),
                    $grantee,
                )],
                default => [sprintf(
                    '`%s` needs CREATE on the schema `%s` — `GRANT CREATE ON SCHEMA %s TO %s`',
                    $this->newOwner,
                    $this->schema,
                    QuotedIdentifier::of('"', $this->schema),
                    $newOwner,
                )],
            },
        ];
    }
}
