<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;

/**
 * The tables below a named one, as the catalog links them: its partitions, the tables that inherit from it, and
 * what stands below those, over any number of steps.
 *
 * A statement names none of them, and PostgreSQL changes, locks and asks about them all the same.
 */
final readonly class TablesBelow
{
    /** Whether the table `t` counts, for a statement that reaches the partitions alone and for one that reaches every table. */
    private const array COUNTS = ['partitions' => 't.relispartition', 'all' => 'true'];

    /**
     * The tables below that the role lacks the right on, sorted and written as a statement needs them.
     *
     * For `Create` it is the schemas of those tables, where a new object of each needs that right alone: the
     * statement names nothing there, so it takes no `USAGE`. The schema of the table itself is left out, because
     * the statement is asked about that one whatever is below.
     *
     * @return list<string>
     */
    #[RawSql(reason: 'walks pg_inherits and asks pg_has_role(), has_table_privilege() and has_schema_privilege() about each table; a right reaches a role through its memberships, which only the server resolves')]
    public static function withoutRight(ReaderSession $session, string $role, int $table, ?PrivilegeClass $class, DescendantReach $reach): array
    {
        [$spelling, $isMissing, $asked] = match ($class) {
            PrivilegeClass::Create => [
                'pg_catalog.quote_ident(n.nspname)',
                'not pg_catalog.has_schema_privilege(?, n.oid, \'CREATE\')'
                .' and n.oid <> (select c.relnamespace from pg_catalog.pg_class c where c.oid = ?)',
                [$role, $table],
            ],
            PrivilegeClass::Trigger => [
                'pg_catalog.format(\'%I.%I\', n.nspname, t.relname)',
                'not pg_catalog.has_table_privilege(?, t.oid, \'TRIGGER\')',
                [$role],
            ],
            default => [
                'pg_catalog.format(\'%I.%I\', n.nspname, t.relname)',
                'not pg_catalog.pg_has_role(?, t.relowner, \'USAGE\')',
                [$role],
            ],
        };

        [$condition, $bindings] = match (true) {
            // The tables below inherit a check and a NOT NULL, unless the constraint says otherwise. Any other
            // constraint of theirs goes with the one of the table above.
            $reach->constraint !== null => [
                'exists (select 1 from pg_catalog.pg_constraint k where k.conrelid = ? and k.conname = ? and k.contype in (\'c\', \'n\') and not k.connoinherit)',
                [$table, $reach->constraint],
            ],
            $reach->keyColumns !== null => [
                'exists (select 1 from pg_catalog.pg_attribute a where a.attrelid = ? and not a.attnotnull'
                .' and a.attname in (select pg_catalog.jsonb_array_elements_text(?::pg_catalog.jsonb)))',
                [$table, json_encode($reach->keyColumns, JSON_THROW_ON_ERROR)],
            ],
            default => ['true', []],
        };

        $counts = self::COUNTS[$reach->partitionsAlone ? 'partitions' : 'all'];

        return self::relations($session->read(static fn (Connection $db): array => $db->select(
            <<<SQL
                with recursive below as (
                    select i.inhrelid as oid from pg_catalog.pg_inherits i where i.inhparent = ?
                     union
                    select i.inhrelid from pg_catalog.pg_inherits i join below b on b.oid = i.inhparent
                )
                select distinct {$spelling} as relation
                  from below b
                  join pg_catalog.pg_class t on t.oid = b.oid
                  join pg_catalog.pg_namespace n on n.oid = t.relnamespace
                 where {$counts} and {$condition} and {$isMissing}
                 order by relation
                SQL,
            [$table, ...$bindings, ...$asked],
        )));
    }

    /**
     * The tables below the named ones, each with the names it and the table above it have in the catalog.
     *
     * A name is compared with the catalog instead of looked up, for the reason {@see IndexTables::of()} gives:
     * a bare one counts for the table the application's search path finds, and a role without `USAGE` on a
     * schema still reads which tables are in it. A named table that is not there yet has none below it.
     *
     * A migration writes a table with its schema or without one, so both names come back. The one without it is
     * there only where the search path finds that table by it.
     *
     * @param  non-empty-list<string>  $named
     * @return array<string, array{bare: string|null, above: non-empty-list<string>}> relation, with its schema =>
     *                                                                                its name without one, and the
     *                                                                                names of the table it is below,
     *                                                                                the one with the schema first
     */
    #[RawSql(reason: 'walks pg_inherits; which tables stand below another has no other representation')]
    public static function of(ReaderSession $session, array $named, DescendantReach $reach): array
    {
        $placeholders = implode(', ', array_fill(0, count($named), '?'));
        $visible = ApplicationSearchPath::visible('c');
        $foundBare = ApplicationSearchPath::visible('t');
        $aboveBare = ApplicationSearchPath::visible('a');
        $counts = self::COUNTS[$reach->partitionsAlone ? 'partitions' : 'all'];

        [$condition, $asked] = match (true) {
            $reach->constraint !== null => [
                'exists (select 1 from pg_catalog.pg_constraint k where k.conrelid = a.oid and k.conname = ? and k.contype in (\'c\', \'n\') and not k.connoinherit)',
                [$reach->constraint],
            ],
            // A trigger that fires once for the statement is on the named table alone.
            $reach->rowTrigger !== null => [
                'exists (select 1 from pg_catalog.pg_trigger g where g.tgrelid = a.oid and g.tgtype & 1 = 1 and ? in (\'\', g.tgname::pg_catalog.text))',
                [$reach->rowTrigger],
            ],
            default => ['true', []],
        };
        $steps = $reach->directlyBelow ? 'b.steps = 1' : 'true';

        $rows = $session->read(static fn (Connection $db): array => $db->select(
            <<<SQL
                with recursive below as (
                    select c.oid as above, i.inhrelid as oid, 1 as steps
                      from pg_catalog.pg_class c
                      join pg_catalog.pg_namespace s on s.oid = c.relnamespace
                      join pg_catalog.pg_inherits i on i.inhparent = c.oid
                     where s.nspname || '.' || c.relname in ({$placeholders})
                        or (c.relname in ({$placeholders}) and {$visible})
                     union
                    select b.above, i.inhrelid, b.steps + 1 from pg_catalog.pg_inherits i join below b on b.oid = i.inhparent
                )
                select distinct on (relation) n.nspname || '.' || t.relname as relation,
                       case when {$foundBare} then t.relname end as bare,
                       s.nspname || '.' || a.relname as qualified,
                       case when {$aboveBare} then a.relname end as name
                  from below b
                  join pg_catalog.pg_class t on t.oid = b.oid
                  join pg_catalog.pg_namespace n on n.oid = t.relnamespace
                  join pg_catalog.pg_class a on a.oid = b.above
                  join pg_catalog.pg_namespace s on s.oid = a.relnamespace
                 where {$counts} and {$steps} and {$condition}
                 order by relation, qualified
                SQL,
            [...$named, ...$named, ...$asked],
        ));

        $below = [];

        foreach ($rows as $row) {
            $relation = is_object($row) ? $row->relation ?? null : null;
            $qualified = is_object($row) ? $row->qualified ?? null : null;

            if (is_object($row) && is_string($relation) && is_string($qualified)) {
                $bare = $row->bare ?? null;
                $name = $row->name ?? null;
                $below[$relation] = ['bare' => is_string($bare) ? $bare : null, 'above' => is_string($name) ? [$qualified, $name] : [$qualified]];
            }
        }

        return $below;
    }

    /**
     * @param  array<mixed>  $rows
     * @return list<string>
     */
    private static function relations(array $rows): array
    {
        $relations = [];

        foreach ($rows as $row) {
            if (is_object($row) && property_exists($row, 'relation') && is_string($row->relation)) {
                $relations[] = $row->relation;
            }
        }

        return $relations;
    }
}
