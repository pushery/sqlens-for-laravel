<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Catalog\Understanding\TopLevelList;
use Pushery\SQLens\Deploy\FurtherPrivileges;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Mysql\Canonical\MysqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What MySQL asks of a statement that its kind and its targets do not show.
 *
 * - A renamed table is two names to MySQL: `ALTER` and `DROP` on the old one, `CREATE` and `INSERT` on
 *   the new one, whether `RENAME TABLE` or `ALTER TABLE … RENAME` renames it. A grant on a single table
 *   holds for one name, so what an account may do under the old name says nothing about the new one. A
 *   renamed column or index needs the `ALTER` on its table alone.
 * - A foreign key in the body of a `CREATE TABLE` needs `REFERENCES` on the table it points at, as one
 *   added by `ADD CONSTRAINT` does. MySQL 8.4 parses a `REFERENCES` written into a column and builds no
 *   key from it, so that one needs nothing.
 * - A `CREATE TABLE` with a query needs `INSERT` on the new table beside the `CREATE`. For a temporary
 *   table MySQL asks for neither, but for a right on the database.
 * - A partition is no object of its own, and the right on its table depends on what is done to it. A drop
 *   needs `DROP` beside `ALTER`, and an exchange `ALTER`, `INSERT`, `CREATE` and `DROP` on both tables.
 *   `TRUNCATE PARTITION` needs `DROP` and no `ALTER`. `ANALYZE`, `OPTIMIZE` and `REPAIR PARTITION` need
 *   `SELECT` and `INSERT`, as the statements of those names do for a table, and any right on the table is
 *   enough for `CHECK PARTITION`. The other partition commands need the `ALTER` alone.
 * - `INSERT`, `UPDATE` and `DELETE` need the right of that name, and `SELECT` beside it where the statement
 *   reads the table as well: to find the rows or to compute a value from a column. `REPLACE` needs `INSERT`
 *   and `DELETE`, and `ON DUPLICATE KEY UPDATE` needs `UPDATE` beside the `INSERT`.
 *
 * {@see MysqlObjectPrivileges} knows the statements about a view, a trigger, a routine, an event and a database, and
 * the ones that maintain a table or create one for the session alone.
 */
final readonly class MysqlFurtherPrivileges implements FurtherPrivileges
{
    /** A name, quoted or bare, with the database in front of it where the statement gives one. */
    public const string NAME = '(?:`(?:[^`]|``)*`|[^\s.`(),;]+)(?:\s*\.\s*(?:`(?:[^`]|``)*`|[^\s.`(),;]+))*';

    /** Another name for the table within the statement. */
    private const string ALIAS = '(?:(?:AS\s+)?'.self::NAME.')?';

    /**
     * An assignment that reads no column: to a literal, a number, a placeholder, one of the words for a fixed
     * value or a function without an argument. Any other value counts as one that does, so a calculation over
     * constants is asked about like one over a column.
     */
    private const string FIXED = self::NAME.'\s*=\s*(?:(?:\w+\s*)?(?:\'\'|"")|-?\d[\w.]*|\?|NULL|TRUE|FALSE|DEFAULT|CURRENT_(?:DATE|TIME|TIMESTAMP)|\w+\(\))';

    /** A number of rows, which the server counts without reading a column. */
    private const string LIMIT = '\s*(?:LIMIT\s+\S+)?';

    /** The words that may stand between the verb and the table. */
    private const string PRIORITY = '(?:(?:LOW_PRIORITY|HIGH_PRIORITY|DELAYED|QUICK|IGNORE)\s+)*';

    public function __construct(
        private MysqlCanonicalization $canonicalization = new MysqlCanonicalization,
    ) {}

    public function furtherRequirementsOf(CapturedStatement $statement): array
    {
        $sql = $this->textOf($statement);

        if (preg_match('/^RENAME\s+TABLES?\s+(.+)$/isD', $sql, $renames) === 1) {
            preg_match_all('/('.self::NAME.')\s+TO\s+('.self::NAME.')/i', $renames[1], $pairs, PREG_SET_ORDER);

            return array_merge(...array_map(fn (array $pair): array => $this->ofRename($pair[1], $pair[2], false), $pairs));
        }

        if (preg_match('/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')(.*)$/isD', $sql, $create) === 1) {
            return [
                ...$this->isFilled($create[2]) ? [$this->on($create[1], PrivilegeClass::Insert)] : [],
                ...$this->referencedIn($create[2]),
            ];
        }

        [$table, $actions] = $this->alterationIn($sql);

        foreach ($actions as $action) {
            if (preg_match('/^RENAME\b(?!\s+(?:COLUMN|INDEX|KEY)\b)\s*(?:(?:TO|AS)\s+|=\s*)?+('.self::NAME.')$/iD', $action, $new) === 1) {
                return $this->ofRename($table, $new[1], true);
            }

            if (preg_match('/^DROP\s+PARTITION\b/i', $action) === 1) {
                return [$this->on($table, PrivilegeClass::Drop)];
            }

            if (preg_match('/^EXCHANGE\s+PARTITION\s+'.self::NAME.'\s+WITH\s+TABLE\s+('.self::NAME.')/i', $action, $other) === 1) {
                return [...$this->ofExchangedTable($table), ...$this->ofExchangedTable($other[1])];
            }
        }

        return [];
    }

    public function ownRequirementsOf(CapturedStatement $statement): ?array
    {
        $sql = $this->textOf($statement);
        [$table, $actions] = $this->alterationIn($sql);

        foreach ($actions as $action) {
            if (preg_match('/^(ANALYZE|CHECK|OPTIMIZE|REPAIR|TRUNCATE)\s+PARTITION\b/i', $action, $command) === 1) {
                return match (strtoupper($command[1])) {
                    'TRUNCATE' => [$this->on($table, PrivilegeClass::Truncate)],
                    'CHECK' => [],
                    default => [$this->on($table, PrivilegeClass::Select), $this->on($table, PrivilegeClass::Insert)],
                };
            }
        }

        $sql = rtrim($sql, '; ');

        return $this->ofRows($sql) ?? new MysqlObjectPrivileges($this->canonicalization)->requirementsOf($sql);
    }

    /**
     * What a statement that writes rows needs on its table, and `null` for any other statement.
     *
     * An `UPDATE` over several tables is asked about for the first one it names. A `DELETE` over several is
     * asked about where it removes the rows of its first table, the form Laravel writes for a join.
     *
     * @return list<PrivilegeRequirement>|null
     */
    private function ofRows(string $sql): ?array
    {
        $fixed = self::FIXED.'(?:\s*,\s*'.self::FIXED.')*';

        if (preg_match('/^(INSERT|REPLACE)\s+'.self::PRIORITY.'(?:INTO\s+)?('.self::NAME.')(.*)$/isD', $sql, $insert) === 1) {
            $repeated = preg_match('/`(?:[^`]|``)*`(*SKIP)(*FAIL)|\bON\s+DUPLICATE\s+KEY\s+UPDATE\s+(.*)$/isD', $insert[3], $changes) === 1;

            return $this->each($insert[2], [
                PrivilegeClass::Insert,
                ...strtoupper($insert[1]) === 'REPLACE' ? [PrivilegeClass::Delete] : [],
                ...$repeated ? [PrivilegeClass::Update] : [],
                ...$repeated && preg_match('/^'.$fixed.'$/iD', $changes[1]) !== 1 ? [PrivilegeClass::Select] : [],
            ]);
        }

        if (preg_match('/^UPDATE\s+'.self::PRIORITY.'('.self::NAME.')\s*(.*)$/isD', $sql, $update) === 1) {
            return $this->each($update[1], [
                PrivilegeClass::Update,
                ...preg_match('/^'.self::ALIAS.'\s*SET\s+'.$fixed.self::LIMIT.'$/iD', $update[2]) === 1 ? [] : [PrivilegeClass::Select],
            ]);
        }

        if (preg_match('/^DELETE\s+'.self::PRIORITY.'FROM\s+('.self::NAME.')\s*(.*)$/isD', $sql, $delete) === 1) {
            return $this->each($delete[1], [
                PrivilegeClass::Delete,
                ...preg_match('/^'.self::ALIAS.self::LIMIT.'$/iD', $delete[2]) === 1 ? [] : [PrivilegeClass::Select],
            ]);
        }

        // The table whose rows go stands in front, by its name or by the other one the statement gives it.
        return preg_match('/^DELETE\s+'.self::PRIORITY.'('.self::NAME.')\s+FROM\s+('.self::NAME.')(?:\s+(?:AS\s+)?('.self::NAME.'))?/i', $sql, $delete) === 1
            && in_array(rtrim($delete[1], ' .*'), array_slice($delete, 2), true)
                ? $this->each($delete[2], [PrivilegeClass::Delete, PrivilegeClass::Select])
                : null;
    }

    /**
     * @param  list<PrivilegeClass>  $classes
     * @return list<PrivilegeRequirement>
     */
    private function each(string $table, array $classes, ?string $renamedTo = null): array
    {
        return array_map(fn (PrivilegeClass $class): PrivilegeRequirement => $this->on($table, $class, $renamedTo), $classes);
    }

    /** The statement without its comments and the contents of its literals, so that no word inside one is read. */
    private function textOf(CapturedStatement $statement): string
    {
        return StringLiteralMask::forDriver($this->canonicalization)
            ->apply($statement->judgedSql() ?? $statement->rawSql);
    }

    /**
     * The table an `ALTER TABLE` changes and its actions. No action for any other statement.
     *
     * A partition command stands alone in its statement or behind `ALGORITHM` and `LOCK`, so it is looked
     * for in each place of the list.
     *
     * @return array{string, list<string>}
     */
    private function alterationIn(string $sql): array
    {
        return preg_match('/^ALTER\s+TABLE\s+('.self::NAME.')\s+(.+?)\s*;?$/isD', $sql, $alter) === 1
            ? [$alter[1], TopLevelList::split($alter[2], ',')]
            : ['', []];
    }

    /**
     * Whether a query fills the table, read from what follows its name. MySQL reserves the words a query
     * starts with, and a definition uses none of them, so one outside of a quoted name is enough.
     */
    private function isFilled(string $definition): bool
    {
        return preg_match('/`(?:[^`]|``)*`(*SKIP)(*FAIL)|\b(?:SELECT|TABLE|VALUES\s+ROW)\b/i', $definition) === 1;
    }

    /** @return list<PrivilegeRequirement> */
    private function ofExchangedTable(string $table): array
    {
        return $this->each($table, [PrivilegeClass::Ownership, PrivilegeClass::Insert, PrivilegeClass::Create, PrivilegeClass::Drop]);
    }

    /**
     * @param  bool  $byAlterTable  whether an `ALTER TABLE` renames it, the one statement that renames a temporary table
     * @return list<PrivilegeRequirement>
     */
    private function ofRename(string $old, string $new, bool $byAlterTable): array
    {
        return [
            ...$this->each($old, [PrivilegeClass::Ownership, PrivilegeClass::Drop], $byAlterTable ? $this->canonical($new) : null),
            ...$this->each($new, [PrivilegeClass::Create, PrivilegeClass::Insert]),
        ];
    }

    /**
     * `REFERENCES` on each table a `FOREIGN KEY` clause points at.
     *
     * @return list<PrivilegeRequirement>
     */
    private function referencedIn(string $sql): array
    {
        preg_match_all('/\bFOREIGN\s+KEY\s*(?:'.self::NAME.'\s*)?\((?:[^()`]|`(?:[^`]|``)*`)*\)\s*REFERENCES\s+('.self::NAME.')/i', $sql, $references);

        return array_map(fn (string $table): PrivilegeRequirement => $this->on($table, PrivilegeClass::References), $references[1]);
    }

    /** The right on a table, whose name is asked about as a target of a statement carries it. */
    private function on(string $table, PrivilegeClass $class, ?string $renamedTo = null): PrivilegeRequirement
    {
        return PrivilegeRequirement::of($this->canonical($table), SchemaObjectType::Table, $class, $renamedTo);
    }

    /** The name as a target of a statement carries it. */
    private function canonical(string $name): string
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }
}
