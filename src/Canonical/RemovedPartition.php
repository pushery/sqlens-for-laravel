<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

/**
 * A statement that deletes the rows of a partition: MySQL's `DROP PARTITION` and `TRUNCATE PARTITION`.
 *
 * The classifier reads both as an `ALTER TABLE` on the table, like every other partition command, so what
 * happens to the rows is read from the canonical text. The command stands alone in its statement, or behind
 * `ALGORITHM` and `LOCK`. PostgreSQL has no command of either name.
 */
final readonly class RemovedPartition
{
    private const string NAME = '(?:`(?:[^`]|``)*`|[^\s.`]+)';

    private const string STATEMENT = '/^ALTER TABLE '.self::NAME.'(?:\.'.self::NAME.')? ((?:[^,()`\'"]+, ?)*)(DROP|TRUNCATE) PARTITION\b/';

    private function __construct(
        /** `DROP` or `TRUNCATE`. */
        public string $command,
        /**
         * Whether the server copies the table for it. A drop with `ALGORITHM=COPY` moves a row into another
         * partition that takes it and deletes the rest. `TRUNCATE PARTITION` accepts the clause and ignores it.
         */
        public bool $copiesTheTable,
    ) {}

    /** The command read from a canonical statement without comments, or null where it is none of the two. */
    public static function read(string $canonical): ?self
    {
        if (preg_match(self::STATEMENT, $canonical, $statement) !== 1) {
            return null;
        }

        return new self(
            $statement[2],
            $statement[2] === 'DROP' && preg_match('/\bALGORITHM ?=? ?COPY\b/i', $statement[1]) === 1,
        );
    }
}
