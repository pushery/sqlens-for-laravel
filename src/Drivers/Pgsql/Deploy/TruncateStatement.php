<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Deploy\TruncateReach;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;

/**
 * A `TRUNCATE` taken apart: the tables it lists and the words behind them.
 *
 * The rights the statement needs and the tables it locks follow from the same words, so both are read here.
 */
final readonly class TruncateStatement
{
    private const string NAME = PgsqlTargetlessPrivileges::NAME;

    private function __construct(
        /** The tables it lists, and whether `CASCADE` goes on to the ones that reference them. */
        public TruncateReach $reach,
        /** Whether `RESTART IDENTITY` starts the sequences of the emptied tables over. */
        public bool $restartsIdentity,
    ) {}

    /**
     * The statement taken apart, or null where the text is no `TRUNCATE`.
     *
     * @param  string  $sql  the statement without its comments. A `TRUNCATE` holds no literal, so there is none to
     *                       blank first.
     */
    public static function read(string $sql, PgsqlCanonicalization $canonicalization = new PgsqlCanonicalization): ?self
    {
        // The list of tables does not end at a comma, so behind one `cascade` is a table of that name.
        if (preg_match('/^TRUNCATE\s+(?:TABLE\s+)?(.+?)(?<!,)((?:\s+(?:RESTART|CONTINUE)\s+IDENTITY)?(?:\s+(?:CASCADE|RESTRICT))?)\s*;?$/isD', $sql, $truncate) !== 1) {
            return null;
        }

        [, $tables, $words] = $truncate;

        preg_match_all('/(?:^|,)\s*(ONLY\b)?\s*\(?\s*('.self::NAME.')/i', $tables, $members, PREG_SET_ORDER);

        $withDescendants = [];
        $alone = [];

        foreach ($members as [, $only, $name]) {
            // An asterisk behind a name asks for the descendants, which come along without it as well.
            $table = self::canonical(rtrim($name, '*'), $canonicalization);

            if ($only === '') {
                $withDescendants[] = $table;
            } else {
                $alone[] = $table;
            }
        }

        return new self(
            new TruncateReach($withDescendants, $alone, cascades: stripos($words, 'CASCADE') !== false),
            stripos($words, 'RESTART') !== false,
        );
    }

    /** The name as a target of a statement carries it. One with more parts than two stays as written. */
    private static function canonical(string $name, PgsqlCanonicalization $canonicalization): string
    {
        $identifier = Identifier::parse($name, $canonicalization);

        return $identifier instanceof Identifier ? $identifier->canonical() : $name;
    }
}
