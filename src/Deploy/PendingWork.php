<?php

declare(strict_types=1);

namespace Pushery\SQLens\Deploy;

use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Contracts\DriverCanonicalization;
use Pushery\SQLens\Subjects\MigrationDirection;
use WeakMap;

/**
 * The migrations this deploy is about to run, as the preflight sees them.
 *
 * A thin type over the resolver's answer, and it exists for one reason: the checks must not depend
 * on the resolver's shape. A check asks "which objects are about to be touched", and the day that
 * answer is assembled differently, one type changes rather than every check.
 *
 * Empty is a legitimate and common state — a deploy with no pending migrations is a deploy, and a
 * gate that treated it as a problem would fire on every second release.
 */
final readonly class PendingWork
{
    /**
     * @param  list<string>  $files  the migration files, in the order the deploy will apply them
     * @param  list<CapturedStatement>  $statements  the captured statements themselves, from the
     *                                               same run `lint` judged — they carry `canonicalSql`,
     *                                               `statementKind` and `targets`, so a caller never
     *                                               has to parse the SQL a second time
     * @param  bool  $statementsComplete  whether `$statements` is everything the deploy will run:
     *                                    true only when every pending migration's `up()` was
     *                                    captured. A check that concludes from an ABSENCE among the
     *                                    statements may do so only then; a migration the capture
     *                                    could not determine contributes none
     * @param  WeakMap<CapturedStatement, list<PrivilegeRequirement>>|null  $declaredPrivileges  what
     *                                                                                           the migration of a statement declares its `DO` blocks need,
     *                                                                                           with `#[DoBlockPrivilege]`, keyed by the statement itself so
     *                                                                                           no position has to line up with `$statements`
     * @param  list<string>  $createdUncaptured  the tables a pending migration the pre-scan kept
     *                                           from running creates and leaves empty, with a
     *                                           Blueprint closure or a raw `CREATE TABLE`, read
     *                                           from its parse. None of
     *                                           its statements is among `$statements`, and behind
     *                                           a guard the create runs only where the table is
     *                                           missing, so a check asks that before it takes one
     *                                           of these for empty. A table a text of the same
     *                                           migration fills from another source is left out
     * @param  DriverCanonicalization|null  $syntax  the grammar of the connection's driver, so a
     *                                               check that matches words of `$statements` can
     *                                               tell them from the content of a string
     */
    public function __construct(
        public array $files = [],
        public array $statements = [],
        public bool $statementsComplete = false,
        public ?WeakMap $declaredPrivileges = null,
        public array $createdUncaptured = [],
        public ?DriverCanonicalization $syntax = null,
    ) {}

    /**
     * What the migration this statement belongs to declares its `DO` blocks need, or nothing.
     *
     * @return list<PrivilegeRequirement>
     */
    public function declaredFor(CapturedStatement $statement): array
    {
        return $this->declaredPrivileges[$statement] ?? [];
    }

    public function isEmpty(): bool
    {
        return $this->files === [];
    }

    /**
     * Whether a check may conclude from what the statements do not contain: every pending migration
     * was captured, and every `up()` statement handed over was read into canonical form.
     *
     * A capture that passes carries no statement it could not canonicalize, so in a run the second
     * half holds whenever the first does. It is asked anyway, because a check that concluded "nothing
     * here waits" from a statement it never read would be answering for something it did not see.
     * Only `up()` runs at deploy time, so a rollback statement decides nothing here.
     */
    public function readInFull(): bool
    {
        return $this->statementsComplete && array_all(
            $this->statements,
            static fn (CapturedStatement $statement): bool => $statement->direction !== MigrationDirection::Up || $statement->canonicalSql !== null,
        );
    }
}
