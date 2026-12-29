<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Catalog\Understanding\TopLevelList;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\FurtherPrivileges;
use Pushery\SQLens\Deploy\PrivilegeClass;
use Pushery\SQLens\Deploy\PrivilegeRequirement;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * What PostgreSQL asks of a statement beside the rights on the objects it names.
 *
 * - `ALTER TABLE … RENAME TO`, every index built on a table and the sequence behind a `serial` or an
 *   identity column put a new name into the schema the table is in. Each needs `CREATE` on that schema,
 *   and owning the table does not bring it. A primary key, a unique constraint and an exclusion
 *   constraint build an index as `CREATE INDEX` does; one that takes over an index with `USING INDEX`
 *   builds none. A renamed column or constraint puts no name into the schema and needs the owner alone.
 * - A key, an exclusion constraint, a `serial` or an identity column in a `CREATE TABLE` builds its index or
 *   its sequence as a step of its own, which finds the new table by its name. So it needs `USAGE` on the
 *   schema beside the `CREATE`, as every statement does that names an object.
 * - A changed column, a new check and a new `NOT NULL` go on to every table below the named one, its partitions
 *   and the tables that inherit from it, and need the owner of each of those. An index is built on every
 *   partition in the schema of that one, which needs `CREATE` there and, with nothing named in it, no `USAGE`.
 *   A row trigger is put on every partition and needs `TRIGGER` on it.
 * - `ALTER TABLE … SET SCHEMA` needs `CREATE` on the schema the table moves to.
 * - `ALTER TABLE … OWNER TO` needs the right to take on the new owner with `SET ROLE`, and the new owner
 *   needs `CREATE` on the schema the table is in.
 * - `PARTITION OF`, `INHERITS`, `INHERIT` and `ATTACH PARTITION` need the owner of the other table as
 *   well.
 * - A foreign key written into a column or into the body of a `CREATE TABLE` needs `REFERENCES` on the
 *   table it points at, as one added by `ADD CONSTRAINT` does.
 * - `TRUNCATE … CASCADE` empties every table that references an emptied one as well and needs `TRUNCATE`
 *   on each of them. `RESTART IDENTITY` starts the sequences of the emptied tables over, which only the
 *   owner of a table may do. Laravel's `truncate()` writes both.
 * - `INSERT`, `UPDATE` and `DELETE` need the right of that name, and `SELECT` beside it where the statement
 *   reads the table as well: to find the rows, to compute a value from a column, to look for the row an
 *   `ON CONFLICT` names, or to return what it wrote. `DO UPDATE` needs `UPDATE` beside the `INSERT`.
 * - An `INSERT` that leaves a `serial` column out takes the next number of its sequence, which needs `USAGE`
 *   on that one. An identity column needs nothing for its sequence.
 * - A temporary table is one of the session alone, so its keys put no name into a schema, and a table it points at
 *   is one of the session as well. What the other statements need whose kind does not stand for a right, is with
 *   {@see PgsqlObjectPrivileges}.
 *
 * The statement is read as a whole rather than by its classified actions: the classification keeps one
 * action of a kind for a table, and two actions of one kind can need different rights.
 */
final readonly class PgsqlFurtherPrivileges implements FurtherPrivileges
{
    private const string NAME = PgsqlTargetlessPrivileges::NAME;

    /** Passes over a quoted name as a whole, so that no word inside one is read as a keyword. */
    private const string PAST_A_QUOTED_NAME = '"(?:[^"]|"")*"(*SKIP)(*FAIL)|';

    /** Another name for the table within the statement. */
    private const string ALIAS = '(?:(?:AS\s+)?'.self::NAME.')?';

    /**
     * An assignment that reads no column: to a literal, a number, a placeholder, one of the words for a fixed
     * value or a function without an argument, with or without a cast. Any other value counts as one that
     * does, so a calculation over constants is asked about like one over a column.
     */
    private const string FIXED = self::NAME.'\s*=\s*(?:(?:\w+\s*)?\'\'|-?\d[\w.]*|\?|\$\d+|NULL|TRUE|FALSE|DEFAULT|CURRENT_(?:DATE|TIME|TIMESTAMP)|(?:\w+\.)?\w+\(\))'
        .'(?:::(?:\w+\.)?(?:\w+|"(?:[^"]|"")*")(?:\(\d+(?:,\s*\d+)?\))?(?:\[\])*)?';

    /**
     * The actions of an `ALTER TABLE` that put a new name into the schema of the table.
     *
     * The name of an added column is read before its type, or a column called `serial` would pass for
     * one of that type.
     */
    private const array NEW_NAMES = [
        '/^RENAME\s+TO\b/i',
        '/^ADD\b(?:[^"]|"(?:[^"]|"")*")*?\b(?:UNIQUE|PRIMARY\s+KEY)\b(?!\s+USING\s+INDEX\b)/i',
        '/^ADD\s+(?:CONSTRAINT\s+'.self::NAME.'\s+)?EXCLUDE\s*(?:\(|USING\b)/i',
        '/^ADD\s+(?:COLUMN\s+)?+(?:IF\s+NOT\s+EXISTS\s+)?+'.self::NAME.'\s+(?:(?:small|big)?serial|serial[248])\b/i',
        '/^(?:ADD|ALTER)\b(?:[^"]|"(?:[^"]|"")*")*?\bGENERATED\s+(?:ALWAYS|BY\s+DEFAULT)\s+AS\s+IDENTITY\b/i',
    ];

    /** What a `CREATE TABLE` builds an index or a sequence for, a type only where a column has it. */
    private const string BUILT_WITH_A_TABLE = 'UNIQUE\b|PRIMARY\s+KEY\b|EXCLUDE\s*(?:\(|USING\b)|GENERATED\s+(?:ALWAYS|BY\s+DEFAULT)\s+AS\s+IDENTITY\b';

    private const string SERIAL_COLUMN = '/[(,]\s*'.self::NAME.'\s+(?:(?:small|big)?serial|serial[248])\b/i';

    /**
     * Forms {@see PgsqlObjectPrivileges} reads that the classifier or the reading of a statement without a target
     * answers as well.
     */
    private const string ANSWERED_ELSEWHERE_TOO = '/^CREATE\s+(?:MATERIALIZED\s+VIEW\s+IF\s+NOT\s+EXISTS|TABLE\s+IF\s+NOT\s+EXISTS|(?:OR\s+REPLACE\s+)?TEMP(?:ORARY)?\s+(?:RECURSIVE\s+)?VIEW)\b/i';

    /**
     * Forms the reading of a statement without a target answers that leave a run open after a hand-over, as the
     * ones {@see PgsqlObjectPrivileges} reads do.
     */
    private const string LEFT_OPEN_AS_WELL = '/^(?:COMMENT\s+ON\s+(?:FUNCTION|PROCEDURE|ROUTINE|AGGREGATE)|CREATE\s+(?:OR\s+REPLACE\s+)?AGGREGATE)\b/i';

    public function __construct(
        private PgsqlCanonicalization $canonicalization = new PgsqlCanonicalization,
    ) {}

    public function furtherRequirementsOf(CapturedStatement $statement): array
    {
        $sql = $this->textOf($statement);

        if (preg_match('/^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?'.self::NAME.'\s+ON\s+(ONLY\s+)?('.self::NAME.')/i', $sql, $index) === 1) {
            return [$this->onTheSchemaOf($index[2]), ...$index[1] === '' ? [$this->onTheSchemasBelow($index[2])] : []];
        }

        $alter = AlterTableStatement::read($sql, $this->canonicalization);

        if ($alter instanceof AlterTableStatement) {
            return $this->ofAlteredTable($alter);
        }

        // A name in quotes is passed over whole on the way to the table: a column may be called "x on y".
        if (preg_match('/^CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+'.self::NAME.'\s+(?:[^"]|"(?:[^"]|"")*")*?\bON\s+('.self::NAME.')(.*)$/isD', $sql, $trigger) === 1) {
            return $this->says($trigger[2], 'FOR\s+(?:EACH\s+)?ROW\b')
                ? [PrivilegeRequirement::below($this->canonical($trigger[1]), PrivilegeClass::Trigger, DescendantReach::toPartitions())]
                : [];
        }

        if (preg_match('/^CREATE\s+(?:\w+\s+){0,2}TABLE\b/i', $sql) === 1) {
            return $this->ofCreatedTable($sql);
        }

        $truncate = TruncateStatement::read($sql, $this->canonicalization);

        if ($truncate instanceof TruncateStatement) {
            return $this->ofTruncatedTables($truncate);
        }

        if (preg_match('/^INSERT\s+INTO\s+('.self::NAME.')\s*(?:AS\s+'.self::NAME.'\s*)?(.*)$/isD', $sql, $insert) === 1) {
            $given = $this->givenColumns($insert[2]);

            return $given === null ? [] : [PrivilegeRequirement::usageOfDefaults($this->canonical($insert[1]), SchemaObjectType::Table, $given)];
        }

        return [];
    }

    /**
     * What a statement that writes rows needs on its table, or what one needs whose kind stands for no right of
     * PostgreSQL. The kind of any other one stands for its right.
     */
    public function ownRequirementsOf(CapturedStatement $statement): ?array
    {
        $sql = rtrim($this->textOf($statement), "; \n\r\t");

        if (preg_match('/^(INSERT|UPDATE|DELETE)\s+(?:INTO\s+|FROM\s+)?(?:ONLY\s+)?('.self::NAME.')\s*(.*)$/isD', $sql, $rows) !== 1) {
            return new PgsqlObjectPrivileges($this->canonicalization)->requirementsOf($sql);
        }

        [, $verb, $table, $rest] = $rows;

        $classes = match (strtoupper($verb)) {
            'INSERT' => [
                PrivilegeClass::Insert,
                ...$this->says($rest, 'ON\s+CONFLICT\s*(?:\(|ON\s+CONSTRAINT\b)|RETURNING\b') ? [PrivilegeClass::Select] : [],
                ...$this->says($rest, 'DO\s+UPDATE\b') ? [PrivilegeClass::Update] : [],
            ],
            'UPDATE' => [
                PrivilegeClass::Update,
                ...preg_match('/^'.self::ALIAS.'\s*SET\s+'.self::FIXED.'(?:\s*,\s*'.self::FIXED.')*$/iD', $rest) === 1 ? [] : [PrivilegeClass::Select],
            ],
            default => [
                PrivilegeClass::Delete,
                ...preg_match('/^'.self::ALIAS.'$/iD', $rest) === 1 ? [] : [PrivilegeClass::Select],
            ],
        };

        return array_map(fn (PrivilegeClass $class): PrivilegeRequirement => $this->on($table, $class), $classes);
    }

    /** Whether the statement leaves the run open where a table or a routine was given away before it. */
    public function leavesTheRunOpenAfterAHandOver(CapturedStatement $statement): bool
    {
        $sql = rtrim($this->textOf($statement), "; \n\r\t");

        return preg_match(self::LEFT_OPEN_AS_WELL, $sql) === 1
            || (preg_match(self::ANSWERED_ELSEWHERE_TOO, $sql) !== 1
                && new PgsqlObjectPrivileges($this->canonicalization)->requirementsOf($sql) !== null);
    }

    /**
     * Whether a change of owner is all the statement does, where it is one. An `ALTER TABLE` can list further actions
     * beside it, and no other statement can.
     */
    public function changesNothingButAnOwner(CapturedStatement $statement): bool
    {
        $alter = AlterTableStatement::read($this->textOf($statement), $this->canonicalization);

        return ! $alter instanceof AlterTableStatement || count($alter->actions) === 1;
    }

    /** The statement without its comments and the contents of its literals, so that no word inside one is read. */
    private function textOf(CapturedStatement $statement): string
    {
        return StringLiteralMask::forDriver($this->canonicalization)
            ->apply($statement->judgedSql() ?? $statement->rawSql);
    }

    /** Whether the words stand in the text outside of a quoted name. */
    private function says(string $text, string $words): bool
    {
        return preg_match('/'.self::PAST_A_QUOTED_NAME.'\b(?:'.$words.')/i', $text) === 1;
    }

    /**
     * The columns an `INSERT` has a value for, as the catalog spells them. Without a list of them the row has
     * one for every column as a rule, so there is nothing to ask and the answer is `null`.
     *
     * @param  string  $values  what follows the table
     * @return list<string>|null
     */
    private function givenColumns(string $values): ?array
    {
        if (preg_match('/^DEFAULT\s+VALUES\b/i', $values) === 1) {
            return [];
        }

        if (preg_match('/^\(\s*('.self::NAME.'(?:\s*,\s*'.self::NAME.')*)\s*\)/', $values, $list) !== 1) {
            return null;
        }

        return array_map(function (string $column): string {
            $identifier = Identifier::parse($column, $this->canonicalization);

            return $identifier instanceof Identifier ? $identifier->catalogName($this->canonicalization) : $column;
        }, TopLevelList::split($list[1], ','));
    }

    /** @return list<PrivilegeRequirement> */
    private function ofAlteredTable(AlterTableStatement $alter): array
    {
        $requirements = [];

        foreach ($alter->actions as $action) {
            if (array_any(self::NEW_NAMES, static fn (string $newName): bool => preg_match($newName, $action) === 1)) {
                $renamedTo = preg_match('/^RENAME\s+TO\s+(.+)$/isD', $action, $renamed) === 1 ? $this->canonical($renamed[1]) : null;
                $requirements[] = $this->onTheSchemaOf($alter->table, $renamedTo);
            }

            if (preg_match('/^SET\s+SCHEMA\s+('.self::NAME.')$/iD', $action, $schema) === 1) {
                $requirements[] = $this->on($schema[1].'.'.$this->unqualified($alter->table), PrivilegeClass::Create);
            }

            if (preg_match('/^OWNER\s+TO\s+('.self::NAME.')$/iD', $action, $owner) === 1) {
                $requirements[] = PrivilegeRequirement::handOver($alter->table, SchemaObjectType::Table, $owner[1]);
            }

            if (preg_match('/^(?:INHERIT|ATTACH\s+PARTITION)\s+('.self::NAME.')/i', $action, $other) === 1) {
                $requirements[] = $this->on($other[1], PrivilegeClass::Ownership);
            }
        }

        foreach ($alter->ownersBelow() as $reach) {
            $requirements[] = PrivilegeRequirement::below($alter->table, PrivilegeClass::Ownership, $reach);
        }

        if ($alter->buildsIndexesBelow()) {
            $requirements[] = $this->onTheSchemasBelow($alter->table);
        }

        return [...$requirements, ...$this->referencedIn(implode(', ', $alter->actions))];
    }

    /** @return list<PrivilegeRequirement> */
    private function ofCreatedTable(string $sql): array
    {
        $parents = match (true) {
            preg_match('/^CREATE\s+(?:\w+\s+){0,2}TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?'.self::NAME.'\s+PARTITION\s+OF\s+('.self::NAME.')/i', $sql, $partition) === 1 => [$partition[1]],
            preg_match('/'.self::PAST_A_QUOTED_NAME.'\bINHERITS\s*\(([^()]+)\)/i', $sql, $inherits) === 1 => TopLevelList::split($inherits[1], ','),
            default => [],
        };

        $inherited = array_map(fn (string $parent): PrivilegeRequirement => $this->on($parent, PrivilegeClass::Ownership), $parents);

        return preg_match('/^CREATE\s+(?:\w+\s+)?TEMP(?:ORARY)?\s/i', $sql) === 1
            ? $inherited
            : [...$this->builtWith($sql), ...$inherited, ...$this->referencedIn($sql)];
    }

    /**
     * The right to put a name into the schema of a created table where an index or a sequence comes with it.
     *
     * @return list<PrivilegeRequirement>
     */
    private function builtWith(string $sql): array
    {
        return preg_match('/^CREATE\s+(?:\w+\s+){0,2}TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?('.self::NAME.')/i', $sql, $table) === 1
            && ($this->says($sql, self::BUILT_WITH_A_TABLE) || preg_match(self::SERIAL_COLUMN, $sql) === 1)
                ? [$this->onTheSchemaOf($table[1])]
                : [];
    }

    /**
     * What a `TRUNCATE` needs beyond the right to empty the tables it names. The tables `CASCADE` and
     * `RESTART IDENTITY` lead to are in the catalog, so each requirement says how far the statement goes.
     *
     * @return list<PrivilegeRequirement>
     */
    private function ofTruncatedTables(TruncateStatement $truncate): array
    {
        $requirements = [];

        if ($truncate->reach->cascades) {
            $requirements[] = PrivilegeRequirement::truncateOnWhatReferences($truncate->reach);
        }

        if ($truncate->restartsIdentity) {
            $requirements[] = PrivilegeRequirement::ownershipOfRestartedSequences($truncate->reach);
        }

        return $requirements;
    }

    /**
     * `REFERENCES` on each table a foreign key in the text points at.
     *
     * @return list<PrivilegeRequirement>
     */
    private function referencedIn(string $sql): array
    {
        preg_match_all('/'.self::PAST_A_QUOTED_NAME.'\bREFERENCES\s+('.self::NAME.')/i', $sql, $references);

        return array_map(fn (string $table): PrivilegeRequirement => $this->on($table, PrivilegeClass::References), $references[1]);
    }

    private function onTheSchemaOf(string $table, ?string $renamedTo = null): PrivilegeRequirement
    {
        return PrivilegeRequirement::createOnSchemaOf($this->canonical($table), SchemaObjectType::Table, $renamedTo);
    }

    /** The right to put an index into the schema of each partition. */
    private function onTheSchemasBelow(string $table): PrivilegeRequirement
    {
        return PrivilegeRequirement::below($this->canonical($table), PrivilegeClass::Create, DescendantReach::toPartitions());
    }

    private function on(string $table, PrivilegeClass $class): PrivilegeRequirement
    {
        return PrivilegeRequirement::of($this->canonical($table), SchemaObjectType::Table, $class);
    }

    /**
     * The name as a target of a statement carries it, so that one table is asked about under one name. A
     * name with more parts than a schema and a table stays as written, for the server to judge.
     */
    private function canonical(string $name): string
    {
        $identifier = Identifier::parse($name, $this->canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }

    /** The last part of a name, without the ones that qualify it. */
    private function unqualified(string $name): string
    {
        return (string) preg_replace('/^(?:(?:"(?:[^"]|"")*"|[^\s."]+)\s*\.\s*)+/', '', $name);
    }
}
