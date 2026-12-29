<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Mysql\Canonical\MysqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What MySQL asks for a statement about a view, a trigger, a routine, an event or a database, for one that
 * maintains a table, and for an object that belongs to the session alone.
 *
 * - `CREATE VIEW` needs `CREATE VIEW` on the view. `OR REPLACE` needs `DROP` on it as well, whether there is one to
 *   replace or not, and so does `ALTER VIEW`. `DROP VIEW` needs `DROP` on each view.
 * - `CREATE TRIGGER` and `DROP TRIGGER` need `TRIGGER` on the table. The second one names the trigger alone, so
 *   its table is asked of the server, in {@see StoredObjectReadings}.
 * - `CREATE PROCEDURE` and `CREATE FUNCTION` need `CREATE ROUTINE` on the database. `ALTER` and `DROP` need
 *   `ALTER ROUTINE`, with `IF EXISTS` also where there is no such routine.
 * - `CREATE EVENT`, `ALTER EVENT` and `DROP EVENT` need `EVENT` on the database, and a renamed event also on the
 *   one it moves to.
 * - `CREATE DATABASE`, `ALTER DATABASE` and `DROP DATABASE` need `CREATE`, `ALTER` and `DROP` on that database.
 * - `CREATE TEMPORARY TABLE` needs `CREATE TEMPORARY TABLES` on the database, and `DROP TEMPORARY TABLE` nothing.
 * - `ANALYZE TABLE` and `OPTIMIZE TABLE` need `SELECT` and `INSERT` on each table.
 *
 * What a form takes beyond that stays unanswered beside it: a view is changed by its definer or by an account that
 * may name one, naming another definer takes a global right, and so does keeping an `OPTIMIZE TABLE` out of the
 * binary log.
 */
final readonly class MysqlObjectPrivileges
{
    private const string NAME = MysqlFurtherPrivileges::NAME;

    /** What an `ALTER DATABASE` without a name starts with. */
    private const string DATABASE_OPTION = '(?:(?:DEFAULT\s+)?(?:CHARACTER\s+SET|CHARSET|COLLATE|ENCRYPTION)|READ\s+ONLY)\b';

    public function __construct(
        private MysqlCanonicalization $canonicalization = new MysqlCanonicalization,
    ) {}

    /**
     * What the statement needs, or null for one that is about none of these.
     *
     * @param  string  $sql  without its comments, the contents of its literals and a semicolon at its end
     * @return list<PrivilegeRequirement>|null
     */
    public function requirementsOf(string $sql): ?array
    {
        $stored = StoredObjectStatement::read($sql, $this->canonicalization);

        return $stored instanceof StoredObjectStatement
            ? $this->ofStored($stored)
            : $this->ofDroppedViews($sql) ?? $this->ofDatabase($sql) ?? $this->ofTemporary($sql) ?? $this->ofMaintained($sql);
    }

    /** @return list<PrivilegeRequirement> */
    private function ofStored(StoredObjectStatement $stored): array
    {
        if ($stored->drops) {
            return [PrivilegeRequirement::of($stored->name, $stored->type, PrivilegeClass::Drop)];
        }

        $isAView = $stored->type === SchemaObjectType::View;

        return [
            match (true) {
                $stored->table !== null => PrivilegeRequirement::of($stored->table, SchemaObjectType::Table, PrivilegeClass::Trigger),
                // The text of a view that is there is changed with the right to create one.
                $stored->creates || $isAView => PrivilegeRequirement::of($stored->name, $stored->type, PrivilegeClass::Create),
                default => PrivilegeRequirement::of($stored->name, $stored->type, PrivilegeClass::Alter),
            },
            ...$isAView && ($stored->replaces || ! $stored->creates)
                ? [PrivilegeRequirement::of($stored->name, $stored->type, PrivilegeClass::Drop)]
                : [],
            ...$stored->newName === null ? [] : [PrivilegeRequirement::of($stored->newName, $stored->type, PrivilegeClass::Create)],
            ...$this->ofTheDefiner($stored),
        ];
    }

    /**
     * What stays open where the definer decides. MySQL lets a few accounts name another one than themselves, and
     * change a view that belongs to another one.
     *
     * @return list<PrivilegeRequirement>
     */
    private function ofTheDefiner(StoredObjectStatement $stored): array
    {
        if ($stored->namesADefiner) {
            return [PrivilegeRequirement::underivable(
                $stored->name,
                $stored->type,
                'privilege_requirement_underivable: the statement names a definer. An account that is not the one it '
                .'names needs SET_ANY_DEFINER or SUPER for that, and which account it names was not compared.',
            )];
        }

        return $stored->type === SchemaObjectType::View && ! $stored->creates
            ? [PrivilegeRequirement::underivable(
                $stored->name,
                $stored->type,
                'privilege_requirement_underivable: ALTER VIEW is for the definer of the view and for an account with '
                .'SET_ANY_DEFINER or SUPER. Which account defined the view was not asked.',
            )]
            : [];
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofDroppedViews(string $sql): ?array
    {
        $names = preg_match('/^DROP\s+VIEW\s+(?:IF\s+EXISTS\s+)?(.+?)(?:\s+(?:RESTRICT|CASCADE))?$/isD', $sql, $drop) === 1
            ? $this->names($drop[1])
            : null;

        return $names === null
            ? null
            : array_map(static fn (string $name): PrivilegeRequirement => PrivilegeRequirement::of($name, SchemaObjectType::View, PrivilegeClass::Drop), $names);
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofDatabase(string $sql): ?array
    {
        if (preg_match('/^(CREATE|ALTER|DROP)\s+(?:DATABASE|SCHEMA)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(?:'.self::DATABASE_OPTION.'|('.self::NAME.'))/i', $sql, $database) !== 1) {
            return null;
        }

        $class = match (strtoupper($database[1])) {
            'CREATE' => PrivilegeClass::Create,
            'DROP' => PrivilegeClass::Drop,
            default => PrivilegeClass::Alter,
        };

        return [isset($database[2])
            ? PrivilegeRequirement::of($this->canonical($database[2]), SchemaObjectType::Database, $class)
            : PrivilegeRequirement::onDatabase($class)];
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofTemporary(string $sql): ?array
    {
        if (preg_match('/^CREATE\s+TEMPORARY\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')/i', $sql, $create) === 1) {
            return [PrivilegeRequirement::temporary($this->canonical($create[1]), SchemaObjectType::Table)];
        }

        if (preg_match('/^DROP\s+TEMPORARY\s+TABLES?\b\s*(?:IF\s+EXISTS\s+)?(.+?)(?:\s+(?:RESTRICT|CASCADE))?$/isD', $sql, $drop) !== 1) {
            return null;
        }

        // Dropping one takes no right. A later statement about a table of the name asks for its rights again.
        return array_map(PrivilegeRequirement::nameLetGo(...), $this->names($drop[1]) ?? []);
    }

    /** @return list<PrivilegeRequirement>|null */
    private function ofMaintained(string $sql): ?array
    {
        if (preg_match('/^(ANALYZE|OPTIMIZE)\s+(NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLES?\s+(.+?)(?:\s+(?:UPDATE|DROP)\s+HISTOGRAM\b.*)?$/isD', $sql, $maintained) !== 1) {
            return null;
        }

        $tables = $this->names($maintained[3]);

        if ($tables === null) {
            return null;
        }

        $on = static fn (PrivilegeClass $class): array => array_map(
            static fn (string $table): PrivilegeRequirement => PrivilegeRequirement::of($table, SchemaObjectType::Table, $class),
            $tables,
        );

        return [...$on(PrivilegeClass::Select), ...$on(PrivilegeClass::Insert), ...strcasecmp($maintained[1], 'OPTIMIZE') === 0 && $maintained[2] !== ''
            ? [PrivilegeRequirement::underivable(
                implode(', ', $tables),
                SchemaObjectType::Table,
                'privilege_requirement_underivable: an OPTIMIZE TABLE that stays out of the binary log takes the global '
                .'OPTIMIZE_LOCAL_TABLE from MySQL 8.4 on, and whether the account has it was not asked.',
            )]
            : []];
    }

    /**
     * The names of a list, each as a target of a statement carries it, or null where the text is no such list.
     *
     * @return list<string>|null
     */
    private function names(string $list): ?array
    {
        if (preg_match('/^'.self::NAME.'(?:\s*,\s*'.self::NAME.')*$/D', $list) !== 1) {
            return null;
        }

        preg_match_all('/'.self::NAME.'/', $list, $names);

        return array_map($this->canonical(...), $names[0]);
    }

    /** The name as a target of a statement carries it. One with more parts than two stays as written. */
    private function canonical(string $name): string
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }
}
