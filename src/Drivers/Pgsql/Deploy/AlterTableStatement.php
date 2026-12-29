<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Catalog\Understanding\TopLevelList;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;

/**
 * An `ALTER TABLE` taken apart: the table, whether `ONLY` stands before it, and the actions.
 *
 * What the statement needs on the tables below the named one and which of them it locks follow from the same
 * words, so both are read here. They are two answers: a new unique constraint locks every partition and asks
 * for the owner of none.
 */
final readonly class AlterTableStatement
{
    private const string NAME = PgsqlTargetlessPrivileges::NAME;

    /** One part of a name, which is all a column and a constraint have. */
    private const string PART = '(?:"(?:[^"]|"")*"|[^\s."(),;]+)';

    private const string NEW_CONSTRAINT = '/^ADD\s+(?:CONSTRAINT\s+'.self::PART.'\s+)?';

    /** The changes of a column that go on to the same column of every table below. */
    private const string PASSED_ON = '(?:SET\s+DATA\s+TYPE|TYPE|(?:SET|DROP)\s+(?:DEFAULT|NOT\s+NULL|EXPRESSION)|SET\s+(?:STATISTICS|STORAGE))\b';

    /** @param  list<string>  $actions */
    private function __construct(
        /** The table as a target of the statement carries it. */
        public string $table,
        /** Whether `ONLY` keeps the statement to the named table. */
        public bool $isAlone,
        public array $actions,
        private PgsqlCanonicalization $canonicalization,
    ) {}

    /**
     * The statement taken apart, or null where the text is no `ALTER TABLE`.
     *
     * @param  string  $sql  the statement without its comments and the contents of its literals
     */
    public static function read(string $sql, PgsqlCanonicalization $canonicalization = new PgsqlCanonicalization): ?self
    {
        if (preg_match('/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(ONLY\s+)?('.self::NAME.')\s+(.+?)\s*;?$/isD', $sql, $alter) !== 1) {
            return null;
        }

        $identifier = Identifier::parse($alter[2], $canonicalization);

        return new self(
            $identifier instanceof Identifier ? $identifier->canonical() : $alter[2],
            $alter[1] !== '',
            TopLevelList::split($alter[3], ','),
            $canonicalization,
        );
    }

    /**
     * The table an `ATTACH PARTITION` or a `DETACH PARTITION` names beside the altered one, as the catalog holds
     * it, or null. PostgreSQL takes neither action in a list, so only the first one is read.
     */
    public function partitionNamed(): ?string
    {
        return preg_match('/^(?:ATTACH|DETACH)\s+PARTITION\s+('.self::NAME.')/i', $this->actions[0] ?? '', $clause) === 1
            ? $this->catalogName($clause[1])
            : null;
    }

    /**
     * How far each action goes below the table with a question for the owner of the tables there. PostgreSQL
     * refuses the actions `ONLY` would have to keep from them, and asks nobody else about the rest.
     *
     * @return list<DescendantReach>
     */
    public function ownersBelow(): array
    {
        return $this->isAlone ? [] : array_values(array_filter(array_map($this->ownersBelowOf(...), $this->actions)));
    }

    /** Whether an action builds an index, which each partition gets as well. */
    public function buildsIndexesBelow(): bool
    {
        return ! $this->isAlone && array_any($this->actions, static fn (string $action): bool => preg_match(
            '/^ADD\b(?:[^"]|"(?:[^"]|"")*")*?\b(?:(?:UNIQUE|PRIMARY\s+KEY)\b(?!\s+USING\s+INDEX\b)|EXCLUDE\s*(?:\(|USING\b))/i',
            $action,
        ) === 1);
    }

    /**
     * The tables below the named one that the statement locks along with it, those of all actions together.
     *
     * @return list<DescendantReach>
     */
    public function locksBelow(): array
    {
        $reaches = [];

        foreach ($this->actions as $action) {
            foreach ($this->lockedBelowBy($action) as $reach) {
                $reaches[$reach->sortKey()] = $reach;
            }
        }

        return array_values($reaches);
    }

    private function ownersBelowOf(string $action): ?DescendantReach
    {
        // A check and a NOT NULL are inherited, unless they say otherwise. The other constraints are not, and a
        // primary key makes its columns NOT NULL.
        if (preg_match(self::NEW_CONSTRAINT.'(?:CHECK\b|NOT\s+NULL\b)/i', $action) === 1) {
            return preg_match('/\bNO\s+INHERIT\b/i', $action) === 1 ? null : DescendantReach::everywhere();
        }

        if (preg_match(self::NEW_CONSTRAINT.'PRIMARY\s+KEY\s*\(([^()]+)\)/i', $action, $key) === 1) {
            return DescendantReach::ofPrimaryKey(array_map($this->catalogName(...), TopLevelList::split($key[1], ',')));
        }

        if (preg_match(self::NEW_CONSTRAINT.'(?:UNIQUE|PRIMARY\s+KEY|EXCLUDE|FOREIGN\s+KEY)\b/i', $action) === 1) {
            return null;
        }

        if (preg_match('/^(?:DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?|RENAME\s+CONSTRAINT\s+)('.self::PART.')/i', $action, $constraint) === 1) {
            return DescendantReach::ofConstraint($this->catalogName($constraint[1]));
        }

        return $this->changesAColumnBelow($action) ? DescendantReach::everywhere() : null;
    }

    /** @return list<DescendantReach> */
    private function lockedBelowBy(string $action): array
    {
        // A constraint of any kind is looked for on every partition before it is dropped. The heirs come along
        // where they inherit it.
        if (preg_match('/^DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?('.self::PART.')/i', $action, $constraint) === 1) {
            return [DescendantReach::toPartitions(), DescendantReach::ofConstraint($this->catalogName($constraint[1]), $this->isAlone)];
        }

        // A column dropped from one table alone stays in its heirs, and each of those is told that it is its own.
        if ($this->isAlone) {
            return preg_match('/^DROP\b/i', $action) === 1 ? [DescendantReach::toChildren()] : [];
        }

        if (preg_match('/^RENAME\s+CONSTRAINT\s+('.self::PART.')/i', $action, $constraint) === 1) {
            return [DescendantReach::ofConstraint($this->catalogName($constraint[1]))];
        }

        if (preg_match('/^(?:DISABLE|ENABLE(?:\s+(?:REPLICA|ALWAYS))?)\s+TRIGGER\s+('.self::PART.')/i', $action, $trigger) === 1) {
            return [DescendantReach::ofRowTrigger(in_array(strtoupper($trigger[1]), ['ALL', 'USER'], true) ? '' : $this->catalogName($trigger[1]))];
        }

        // An identity column is one in every partition and in no heir, and no heir has a foreign key of the table.
        if (preg_match('/^ALTER\s+(?:CONSTRAINT\s|(?:COLUMN\s+)?'.self::PART.'\s+(?:ADD\s+GENERATED|SET\s+GENERATED|RESTART|DROP\s+IDENTITY)\b)/i', $action) === 1) {
            return [DescendantReach::toPartitions()];
        }

        return $this->changesAColumnBelow($action) ? [DescendantReach::everywhere()] : [];
    }

    /** Whether the action adds, drops, renames or changes a column in a way the tables below take over. */
    private function changesAColumnBelow(string $action): bool
    {
        return preg_match(
            '/^(?:ADD|DROP|RENAME(?!\s+TO\b)(?!\s+CONSTRAINT\b)|ALTER\s+(?:COLUMN\s+)?'.self::PART.'\s+'.self::PASSED_ON.')\b/i',
            $action,
        ) === 1;
    }

    /** The name as the catalog holds it. */
    private function catalogName(string $name): string
    {
        $identifier = Identifier::parse(trim($name), $this->canonicalization);

        return $identifier instanceof Identifier ? $identifier->catalogName($this->canonicalization) : trim($name);
    }
}
