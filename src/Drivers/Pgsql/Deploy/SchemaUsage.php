<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Deploy\TruncateReach;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * The schemas the migration role may not use, although the pending statements name objects in them.
 *
 * PostgreSQL looks no name up in a schema without `USAGE` on it, whoever owns the object. A name with its
 * schema is refused with `permission denied for schema`. A bare one is looked up along the search path, and
 * the path passes over a schema the role may not use.
 *
 * A statement that creates an object under a name with its schema, or replaces a view or a routine under one,
 * needs `CREATE` there and no `USAGE`. Under a bare name the object lands in the first schema of the path the
 * role may use.
 *
 * The question goes to the catalog instead of through a lookup of the name. A lookup runs with the rights of
 * the reading connection, and where that is the migration role's own, it is refused for the right in question.
 */
final readonly class SchemaUsage
{
    /**
     * The schema each requirement lacks the right on, by the key of the requirement and spelled as in the
     * catalog. One that is not there yet is left out: the run creates it, and its owner may use it.
     *
     * A bare name means the object in the first schema of the path that holds one and that the role may use. So
     * the right is missing where the role may use none of the schemas that hold the name, and the first of them
     * is answered.
     *
     * A name that no schema of the path holds belongs to an object the run creates. Where it lands behind a
     * schema the role may not use, that schema is answered unless the role may create where it lands.
     *
     * @param  list<PrivilegeRequirement>  $requirements
     * @return array<string, string>
     */
    #[RawSql(reason: 'asks has_schema_privilege() about the schemas a name can mean; a grant reaches a role through its memberships, which only the server resolves')]
    public static function missing(ReaderSession $session, string $role, array $requirements): array
    {
        $names = [];

        foreach ($requirements as $requirement) {
            if (self::namesAnObject($requirement)) {
                $names[] = [
                    'key' => $requirement->sortKey(),
                    'name' => $requirement->object,
                    'type' => $requirement->objectType->value,
                    'is_created' => $requirement->class === PrivilegeClass::Create && ! $requirement->onItsSchema,
                ];
            }
        }

        if ($names === []) {
            return [];
        }

        $rows = $session->read(static fn (Connection $db): array => $db->select(
            'with path as ('.ApplicationSearchPath::named().')'.<<<'SQL'
                , asked as (
                    select r.key, r.type, r.is_created,
                           i.parts[pg_catalog.array_length(i.parts, 1)] as object,
                           i.parts[pg_catalog.array_length(i.parts, 1) - 1] as qualifier
                      from pg_catalog.jsonb_to_recordset(?::pg_catalog.jsonb)
                           as r(key pg_catalog.text, name pg_catalog.text, type pg_catalog.text, is_created pg_catalog.bool)
                     cross join lateral pg_catalog.parse_ident(r.name, false) as i(parts)
                ),
                place as (
                    select a.*, n.oid, n.nspname, 1 as rank
                      from asked a
                      join pg_catalog.pg_namespace n on n.nspname = a.qualifier
                     where not a.is_created
                    union all
                    select a.*, n.oid, n.nspname, pg_catalog.row_number() over (partition by a.key order by p.rank)
                      from asked a
                     cross join path p
                      join pg_catalog.pg_namespace n on n.nspname = case when p.name = '$user' then ? else p.name end
                     where a.qualifier is null
                ),
                candidate as (
                    select p.key, p.nspname, p.rank, p.qualifier is not null or (t.is_there and not p.is_created) as is_meant,
                           pg_catalog.has_schema_privilege(?, p.oid, 'USAGE') as may_use,
                           pg_catalog.has_schema_privilege(?, p.oid, 'CREATE') as may_create
                      from place p
                     cross join lateral (
                           select case p.type
                                       when 'routine' then exists (select 1 from pg_catalog.pg_proc o where o.pronamespace = p.oid and o.proname = p.object)
                                       when 'type' then exists (select 1 from pg_catalog.pg_type o where o.typnamespace = p.oid and o.typname = p.object)
                                       else exists (select 1 from pg_catalog.pg_class o where o.relnamespace = p.oid and o.relname = p.object)
                                  end as is_there
                           ) t
                ),
                answer as (
                    select distinct on (c.key) c.key, (pg_catalog.array_agg(c.nspname order by c.rank))[1]::pg_catalog.text as schema,
                           case when c.is_meant
                                then pg_catalog.bool_or(c.may_use)
                                else (pg_catalog.array_agg(c.may_create or c.rank = 1 order by c.rank) filter (where c.may_use))[1]
                           end as is_reached
                      from candidate c
                     group by c.key, c.is_meant
                     order by c.key, c.is_meant desc
                )
                select a.key as requirement, a.schema as unusable from answer a where a.is_reached is not true
                SQL,
            [json_encode($names, JSON_THROW_ON_ERROR), $role, $role, $role],
        ));

        $schemas = [];

        foreach ($rows as $row) {
            $requirement = is_object($row) ? $row->requirement ?? null : null;
            $schema = is_object($row) ? $row->unusable ?? null : null;

            if (is_string($requirement) && is_string($schema)) {
                $schemas[$requirement] = $schema;
            }
        }

        return $schemas;
    }

    /**
     * Whether the server looks up the name the requirement stands under.
     *
     * It does not for a schema, an extension, a database and a role, which are in no schema, nor for an object of
     * the session, nor for the view or the routine a `CREATE OR REPLACE` replaces. The tables a `CASCADE` reaches,
     * the ones below a table and the sequences behind a default are followed in the catalog, and the table the
     * statement names is a requirement of its own.
     */
    private static function namesAnObject(PrivilegeRequirement $requirement): bool
    {
        return $requirement->isDerived()
            && ! in_array($requirement->objectType, [
                SchemaObjectType::Schema, SchemaObjectType::Extension, SchemaObjectType::Database, SchemaObjectType::Role,
            ], true)
            && $requirement->class !== PrivilegeClass::Temporary
            && ! $requirement->reach instanceof TruncateReach
            && $requirement->givenColumns === null
            && ! $requirement->below instanceof DescendantReach
            && ! $requirement->replaces;
    }
}
