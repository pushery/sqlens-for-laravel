<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;

/**
 * The sequences that fill the columns an `INSERT` leaves out, as the catalog links them.
 *
 * A `serial` column has `nextval()` as its default, and PostgreSQL asks the role that inserts for `USAGE` or
 * `UPDATE` on the sequence. The sequence of an identity column is part of the column instead: it has no
 * default, and the right to insert is enough.
 */
final readonly class DefaultSequences
{
    /**
     * The sequences the role may not use, schema-qualified and quoted where a name needs it, sorted.
     *
     * The catalog links every default to the table of its column, and the one of a `serial` column to the
     * sequence as well. `has_sequence_privilege()` raises an error for a relation that is no sequence, and
     * PostgreSQL checks the conditions of a `where` in an order of its own. So a `case` holds the question
     * back until the relation is known to be one.
     *
     * @param  list<string>  $givenColumns  the columns the statement has a value for, whose defaults it does not take
     * @return list<string>
     */
    #[RawSql(reason: 'reads pg_attrdef and pg_depend for the sequence behind a default and asks has_sequence_privilege() about it; neither has another representation')]
    public static function withoutUsage(ReaderSession $session, string $role, int $table, array $givenColumns): array
    {
        $rows = $session->read(static fn (Connection $db): array => $db->select(
            <<<'SQL'
                select distinct pg_catalog.format('%I.%I', n.nspname, s.relname) as relation
                  from pg_catalog.pg_attrdef d
                  join pg_catalog.pg_attribute a on a.attrelid = d.adrelid and a.attnum = d.adnum
                  join pg_catalog.pg_depend u on u.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass and u.objid = d.oid
                                             and u.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
                  join pg_catalog.pg_class s on s.oid = u.refobjid
                  join pg_catalog.pg_namespace n on n.oid = s.relnamespace
                 where d.adrelid = ?
                   and a.attname not in (select pg_catalog.jsonb_array_elements_text(?::pg_catalog.jsonb))
                   and case when s.relkind = 'S' then not pg_catalog.has_sequence_privilege(?, s.oid, 'USAGE, UPDATE') else false end
                 order by relation
                SQL,
            [$table, json_encode($givenColumns, JSON_THROW_ON_ERROR), $role],
        ));

        $sequences = [];

        foreach ($rows as $row) {
            if (is_object($row) && property_exists($row, 'relation') && is_string($row->relation)) {
                $sequences[] = $row->relation;
            }
        }

        return $sequences;
    }
}
