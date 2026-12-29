<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\Identifier;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\StringLiteralMask;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;

/**
 * How far below a table a statement names its lock goes.
 *
 * PostgreSQL takes the lock of the named table on its partitions as well, and on the tables that inherit from it
 * where the statement goes on to those. A session that reads one partition under its own name holds a lock there
 * and none on the table above, and the statement waits for it all the same.
 *
 * Which tables are below is in the catalog. Whether the statement stops at the one it names is in its words:
 * `ONLY`, a trigger for the statement instead of the row, an action that concerns the named table alone.
 */
final readonly class LockReach
{
    private const string NAME = PgsqlTargetlessPrivileges::NAME;

    /**
     * The tables the statement locks along with the named one, or none where it locks that one alone.
     *
     * @param  string  $table  the named table in canonical form
     * @return list<DescendantReach>
     */
    public static function of(CapturedStatement $statement, string $table): array
    {
        $canonicalization = new PgsqlCanonicalization;
        $sql = self::textOf($statement, $canonicalization);

        return match ($statement->statementKind) {
            // A name in quotes is passed over whole: an index may be called "on only one".
            StatementKind::CreateIndex => preg_match('/^(?:[^"]|"(?:[^"]|"")*")*?\bON\s+ONLY\s/i', $sql) === 1 ? [] : [DescendantReach::toPartitions()],
            // Each partition gets its turn, whatever is done to the rows or to the indexes.
            StatementKind::Reindex, StatementKind::RebuildTable => [DescendantReach::toPartitions()],
            StatementKind::DropTable => [DescendantReach::everywhere()],
            StatementKind::TruncateTable => in_array($table, TruncateStatement::read($sql, $canonicalization)->reach->withDescendants ?? [], true)
                ? [DescendantReach::everywhere()]
                : [],
            StatementKind::DdlOther => self::ofTrigger($sql, $canonicalization),
            default => AlterTableStatement::read($sql, $canonicalization)?->locksBelow() ?? [],
        };
    }

    /**
     * The table an `ATTACH PARTITION` or a `DETACH PARTITION` names in its clause, as the catalog holds it, or
     * null. Every form of the two locks it ACCESS EXCLUSIVE, although it is no target of the statement.
     */
    public static function namedPartition(CapturedStatement $statement): ?string
    {
        $canonicalization = new PgsqlCanonicalization;

        return AlterTableStatement::read(self::textOf($statement, $canonicalization), $canonicalization)?->partitionNamed();
    }

    /** The statement without its comments and the contents of its literals. */
    private static function textOf(CapturedStatement $statement, PgsqlCanonicalization $canonicalization): string
    {
        return StringLiteralMask::forDriver($canonicalization)->apply($statement->judgedSql() ?? $statement->rawSql);
    }

    /**
     * A trigger that fires for each row is on every partition as well. A policy and a rule are on one table.
     *
     * @return list<DescendantReach>
     */
    private static function ofTrigger(string $sql, PgsqlCanonicalization $canonicalization): array
    {
        if (preg_match('/^DROP\s+TRIGGER\s+(?:IF\s+EXISTS\s+)?('.self::NAME.')\s+ON\b/i', $sql, $dropped) === 1) {
            $trigger = Identifier::parse($dropped[1], $canonicalization);

            return [DescendantReach::ofRowTrigger($trigger instanceof Identifier ? $trigger->catalogName($canonicalization) : $dropped[1])];
        }

        return preg_match('/^CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\b(?:[^"]|"(?:[^"]|"")*")*?\bFOR\s+(?:EACH\s+)?ROW\b/i', $sql) === 1
            || preg_match('/^ALTER\s+TRIGGER\b(?:[^"]|"(?:[^"]|"")*")*?\bRENAME\s+TO\b/i', $sql) === 1
                ? [DescendantReach::toPartitions()]
                : [];
    }
}
