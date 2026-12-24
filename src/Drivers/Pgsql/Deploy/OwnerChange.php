<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Canonical\QuotedIdentifier;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\Checks\PreflightStateUnreadable;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What PostgreSQL says about the two roles of a change of owner, beside who owns the object today.
 *
 * The role that runs the statement has to be able to take on the new owner with `SET ROLE`, which a membership
 * gives unless it was granted without that option, and the new owner needs `CREATE` on the schema the object is
 * in. With both, the role could as well drop the object and create it again as the new owner, and PostgreSQL
 * lets a change of owner do no more than that. A superuser runs the statement without either.
 */
final readonly class OwnerChange
{
    private function __construct(
        /** The new owner as the server spells it. */
        public string $newOwner,
        /** The schema the object is in, or lands in where the run creates it. */
        public string $schema,
        /** Whether the object belongs to that role already. */
        public bool $isDone,
        /** Whether the migration role may take on the new owner. */
        public bool $mayTakeOn,
        /** Whether the new owner may create in the schema. */
        public bool $newOwnerMayCreate,
    ) {}

    /**
     * @param  string  $newOwner  as the statement names it
     * @param  int|null  $oid  the object, or null for one the run creates, which belongs to the migration role then
     */
    #[RawSql(reason: 'reads who owns an object and asks pg_has_role() and has_schema_privilege() about two roles; a membership and a grant reach a role through other roles, which only the server resolves')]
    public static function read(ReaderSession $session, string $role, PrivilegeRequirement $requirement, string $newOwner, ?int $oid): self
    {
        [$object, $binding] = match (true) {
            $oid === null => [
                'select null::pg_catalog.oid as owner, '.ApplicationSearchPath::landingSchema().' as schema',
                $requirement->object,
            ],
            $requirement->objectType === SchemaObjectType::Routine => [
                'select p.proowner as owner, s.nspname::pg_catalog.text as schema'
                .' from pg_catalog.pg_proc p join pg_catalog.pg_namespace s on s.oid = p.pronamespace where p.oid = ?',
                $oid,
            ],
            default => [
                'select c.relowner as owner, s.nspname::pg_catalog.text as schema'
                .' from pg_catalog.pg_class c join pg_catalog.pg_namespace s on s.oid = c.relnamespace where c.oid = ?',
                $oid,
            ],
        };

        // Without quotes each of these words is the role that runs the statement, and a role of that name has to
        // be quoted. The deploy connects as the migration role, so the session is that role as well.
        $identifier = preg_match('/^(?:CURRENT_USER|CURRENT_ROLE|SESSION_USER)$/iD', $newOwner) === 1
            ? QuotedIdentifier::of('"', $role)
            : $newOwner;

        $row = $session->read(static fn (Connection $db): array => $db->select(
            'select n.rolname::pg_catalog.text as new_owner, o.schema, coalesce(o.owner = n.oid, false) as is_done,'
            .' pg_catalog.pg_has_role(m.oid, n.oid, \'SET\') as may_take_on,'
            .' m.rolsuper or pg_catalog.has_schema_privilege(n.oid, o.schema, \'CREATE\') as may_create'
            .' from ('.$object.') o'
            .' join pg_catalog.pg_roles m on m.rolname = ?'
            .' join pg_catalog.pg_roles n on n.rolname = (pg_catalog.parse_ident(?))[1]',
            [$binding, $role, $identifier],
        ))[0] ?? null;

        $name = is_object($row) ? $row->new_owner ?? null : null;
        $schema = is_object($row) ? $row->schema ?? null : null;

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
            isDone: ($row->is_done ?? false) === true,
            mayTakeOn: ($row->may_take_on ?? false) === true,
            newOwnerMayCreate: ($row->may_create ?? false) === true,
        );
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

        return [
            ...$this->mayTakeOn ? [] : [sprintf(
                'it has to be able to take on that role — `GRANT %s TO %s WITH SET TRUE`',
                $newOwner,
                QuotedIdentifier::of('"', $role),
            )],
            ...$this->newOwnerMayCreate ? [] : [sprintf(
                '`%s` needs CREATE on the schema `%s` — `GRANT CREATE ON SCHEMA %s TO %s`',
                $this->newOwner,
                $this->schema,
                QuotedIdentifier::of('"', $this->schema),
                $newOwner,
            )],
        ];
    }
}
