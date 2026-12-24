<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;

/**
 * The tables a `TRUNCATE` empties and the role lacks a right on, as the catalog links them.
 *
 * PostgreSQL empties the heirs and partitions of a table written without `ONLY` along with it, and asks for no
 * right on them. `CASCADE` adds every table with a foreign key to an emptied one, then the tables that
 * reference those, until no new one comes, and asks for `TRUNCATE` on each. `RESTART IDENTITY` starts the
 * sequences of all emptied tables over, which it allows their owner alone.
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

    /**
     * The tables `CASCADE` empties beyond the named ones and the role holds no `TRUNCATE` on.
     *
     * @param  list<int>  $withDescendants
     * @param  list<int>  $alone
     * @return list<string>
     */
    public static function withoutTruncate(ReaderSession $session, string $role, array $withDescendants, array $alone): array
    {
        return self::denied(
            $session,
            'select f.conrelid as oid from followed f except select m.oid from named m',
            'not pg_catalog.has_table_privilege(?, t.oid, \'TRUNCATE\')',
            $role,
            $withDescendants,
            $alone,
        );
    }

    /**
     * The emptied tables that own a sequence and do not belong to the role. A sequence of a table always has
     * the owner of that table.
     *
     * @param  list<int>  $withDescendants
     * @param  list<int>  $alone
     * @return list<string>
     */
    public static function withSequencesOfOthers(ReaderSession $session, string $role, array $withDescendants, array $alone, bool $cascades): array
    {
        return self::denied(
            $session,
            'select m.oid from named m'.($cascades ? ' union select f.conrelid from followed f' : ''),
            'exists (select 1 from pg_catalog.pg_depend d join pg_catalog.pg_class s on s.oid = d.objid and s.relkind = \'S\''
            .' where d.classid = \'pg_catalog.pg_class\'::pg_catalog.regclass and d.objsubid = 0'
            .' and d.refclassid = \'pg_catalog.pg_class\'::pg_catalog.regclass and d.refobjid = t.oid and d.refobjsubid > 0'
            .' and d.deptype in (\'a\', \'i\') and not pg_catalog.pg_has_role(?, s.relowner, \'USAGE\'))',
            $role,
            $withDescendants,
            $alone,
        );
    }

    /**
     * The emptied tables the condition holds for, schema-qualified and quoted where a name needs it, sorted.
     *
     * @param  literal-string  $emptied  which of the tables in reach the question is about
     * @param  literal-string  $condition  about the table `t`, with one binding, the role
     * @param  list<int>  $withDescendants
     * @param  list<int>  $alone
     * @return list<string>
     */
    #[RawSql(reason: 'walks pg_inherits, pg_constraint and pg_depend the way the server does; which tables a TRUNCATE empties has no other representation')]
    private static function denied(ReaderSession $session, string $emptied, string $condition, string $role, array $withDescendants, array $alone): array
    {
        $reach = self::REACH;

        $rows = $session->read(static fn (Connection $db): array => $db->select(
            <<<SQL
                select pg_catalog.format('%I.%I', n.nspname, t.relname) as relation
                  from ({$reach} {$emptied}) emptied
                  join pg_catalog.pg_class t on t.oid = emptied.oid
                  join pg_catalog.pg_namespace n on n.oid = t.relnamespace
                 where {$condition}
                 order by relation
                SQL,
            ['{'.implode(',', $withDescendants).'}', '{'.implode(',', $alone).'}', $role],
        ));

        $tables = [];

        foreach ($rows as $row) {
            if (is_object($row) && property_exists($row, 'relation') && is_string($row->relation)) {
                $tables[] = $row->relation;
            }
        }

        return $tables;
    }
}
