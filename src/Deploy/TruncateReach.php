<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

/**
 * How far a `TRUNCATE` goes beyond the tables it names.
 *
 * The statement holds the words, and the catalog knows which tables they mean: the descendants of a table
 * written without `ONLY`, and under `CASCADE` every table that references an emptied one, over any number
 * of steps. So a requirement carries the words, and the driver's check asks the server for the tables.
 *
 * All tables of one statement stand together. A table that is emptied as the descendant of one of them asks
 * for no right of its own, also where it references another of them, and a requirement for each table alone
 * could not tell.
 */
final readonly class TruncateReach
{
    /**
     * @param  list<string>  $withDescendants  the tables whose heirs and partitions are emptied with them
     * @param  list<string>  $alone  the tables written with `ONLY`
     * @param  bool  $cascades  whether the tables that reference an emptied one are emptied as well
     */
    public function __construct(
        public array $withDescendants,
        public array $alone,
        public bool $cascades,
    ) {}

    /** The tables as a statement lists them. */
    public function tables(): string
    {
        return implode(', ', [
            ...$this->withDescendants,
            ...array_map(static fn (string $table): string => 'ONLY '.$table, $this->alone),
        ]);
    }

    /** @return array{with_descendants: list<string>, alone: list<string>, cascades: bool} */
    public function toArray(): array
    {
        return [
            'with_descendants' => $this->withDescendants,
            'alone' => $this->alone,
            'cascades' => $this->cascades,
        ];
    }
}
