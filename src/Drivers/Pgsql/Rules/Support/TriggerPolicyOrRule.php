<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Rules\Support;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;

/**
 * The table a statement about a trigger, a policy or a rule acts on, and whether it waits for readers there.
 *
 * The classifier gives these statements no target, so the table is read from their text. `CREATE TRIGGER` takes
 * SHARE ROW EXCLUSIVE on it, which a session that only reads does not delay. Every other one of them takes
 * ACCESS EXCLUSIVE.
 */
final readonly class TriggerPolicyOrRule
{
    /** One part of a name. A dot ends it, so that a quoted part behind an unquoted one is read with it. */
    private const string PART = '(?:"(?:[^"]|"")+"|[^\s."(),;]+)';

    private const string STATEMENT = '/^(?:CREATE (?:OR REPLACE )?(?:CONSTRAINT )?TRIGGER|(?:ALTER|DROP) TRIGGER|(?:CREATE|ALTER|DROP) POLICY|(?:CREATE (?:OR REPLACE )?|ALTER |DROP )RULE)\b/i';

    private function __construct(
        /** The table as the statement writes it, in canonical form. */
        public string $table,
        /** Whether a session that only reads the table lets the statement through. */
        public bool $letsReadersThrough,
    ) {}

    /** The statement read, or null where it is about none of the three. */
    public static function read(?StatementKind $kind, string $canonical): ?self
    {
        if ($kind !== StatementKind::DdlOther) {
            return null;
        }

        $sql = StringLiteralMask::forDriver(new PgsqlCanonicalization)->apply($canonical);

        // A rule names its event after ON and its table after TO; the others name the table after ON. A quoted
        // name is passed over as a whole, because the name of a trigger can hold either word.
        $after = preg_match('/^CREATE (?:OR REPLACE )?RULE\b/i', $sql) === 1 ? 'TO' : 'ON';

        if (preg_match(self::STATEMENT, $sql) !== 1
            || preg_match('/"(?:[^"]|"")*"(*SKIP)(*FAIL)|\b'.$after.'\s+('.self::PART.'(?:\.'.self::PART.')?)/i', $sql, $table) !== 1) {
            return null;
        }

        return new self($table[1], preg_match('/^CREATE (?:OR REPLACE )?(?:CONSTRAINT )?TRIGGER\b/i', $sql) === 1);
    }

    /** The table as the catalog holds it, without the quotes of the statement. */
    public function catalogName(): string
    {
        $canonicalization = new PgsqlCanonicalization;
        $identifier = Identifier::parse($this->table, $canonicalization);

        return $identifier instanceof Identifier ? $identifier->catalogName($canonicalization) : $this->table;
    }
}
