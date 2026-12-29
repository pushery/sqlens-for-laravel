<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * Where PostgreSQL keeps the owner and the schema of an object.
 *
 * A routine and a type are no relations, so each of them has its oid in a catalog of its own. Everything else a
 * statement of a migration names in a schema is in `pg_class`.
 */
final readonly class ObjectCatalog
{
    /**
     * The objects of the kind this one is of, as rows of `oid`, `owner` and `namespace`.
     *
     * Each catalog is written out, so that the source of a question names every relation it reads.
     *
     * @return literal-string
     */
    public static function rowsOf(SchemaObjectType $type): string
    {
        return match ($type) {
            SchemaObjectType::Routine => '(select p.oid, p.proowner as owner, p.pronamespace as namespace from pg_catalog.pg_proc p)',
            SchemaObjectType::Type => '(select t.oid, t.typowner as owner, t.typnamespace as namespace from pg_catalog.pg_type t)',
            default => '(select c.oid, c.relowner as owner, c.relnamespace as namespace from pg_catalog.pg_class c)',
        };
    }
}
