<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

/**
 * How far a statement goes below the table it names.
 *
 * A partitioned table has its partitions below it, and a table others inherit from has its heirs. A change of a
 * column reaches both, an index and a row trigger the partitions alone. Which tables those are is in the
 * catalog, so a requirement carries how far the statement goes and the driver's check asks the server for them.
 */
final readonly class DescendantReach
{
    /** @param  list<string>|null  $keyColumns */
    private function __construct(
        /** Whether the statement reaches the partitions and no heir. */
        public bool $partitionsAlone = false,
        /** Whether it stops at the tables directly below the named one. */
        public bool $directlyBelow = false,
        /** The constraint it is about, which goes below the table only where the tables there inherit it. */
        public ?string $constraint = null,
        /** The columns of a new primary key. One that may hold NULL until then changes below the table as well. */
        public ?array $keyColumns = null,
        /**
         * The trigger it is about, which is on the partitions only where it fires for each row. An empty name,
         * which no trigger has, means any trigger of the table.
         */
        public ?string $rowTrigger = null,
    ) {}

    /** Every table below the named one. */
    public static function everywhere(): self
    {
        return new self;
    }

    public static function toPartitions(): self
    {
        return new self(partitionsAlone: true);
    }

    public static function toChildren(): self
    {
        return new self(directlyBelow: true);
    }

    /** @param  string  $constraint  as the catalog spells it */
    public static function ofConstraint(string $constraint, bool $directlyBelow = false): self
    {
        return new self(directlyBelow: $directlyBelow, constraint: $constraint);
    }

    /** @param  list<string>  $columns  as the catalog spells them */
    public static function ofPrimaryKey(array $columns): self
    {
        return new self(keyColumns: $columns);
    }

    /** @param  string  $trigger  as the catalog spells it, or empty for any trigger of the table */
    public static function ofRowTrigger(string $trigger): self
    {
        return new self(partitionsAlone: true, rowTrigger: $trigger);
    }

    /** The part of a key that tells two reaches of one table apart. */
    public function sortKey(): string
    {
        return ($this->partitionsAlone ? 'its partitions' : 'everything below it')
            .($this->directlyBelow ? ' by one step' : '')
            .($this->constraint === null ? '' : ' with the constraint '.$this->constraint)
            .($this->keyColumns === null ? '' : ' with the key '.implode(', ', $this->keyColumns))
            .($this->rowTrigger === null ? '' : ' with the trigger '.$this->rowTrigger);
    }

    /** @return array{partitions_alone: bool, directly_below?: true, constraint?: string, key_columns?: list<string>, row_trigger?: string} */
    public function toArray(): array
    {
        return [
            'partitions_alone' => $this->partitionsAlone,
            ...$this->directlyBelow ? ['directly_below' => true] : [],
            ...$this->constraint === null ? [] : ['constraint' => $this->constraint],
            ...$this->keyColumns === null ? [] : ['key_columns' => $this->keyColumns],
            ...$this->rowTrigger === null ? [] : ['row_trigger' => $this->rowTrigger],
        ];
    }
}
