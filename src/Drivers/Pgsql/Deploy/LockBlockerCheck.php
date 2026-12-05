<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Catalog\Activity\ActivityRequest;
use Pushery\SQLens\Catalog\Activity\LockMode;
use Pushery\SQLens\Catalog\Activity\LongRunningSession;
use Pushery\SQLens\Catalog\CatalogSkip;
use Pushery\SQLens\Categories\Category;
use Pushery\SQLens\Contracts\ActivityReader;
use Pushery\SQLens\Contracts\PreflightCheck;
use Pushery\SQLens\Deploy\CheckResult;
use Pushery\SQLens\Deploy\DeployNotice;
use Pushery\SQLens\Deploy\PreflightContext;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\ShareUpdateExclusiveAlter;
use Pushery\SQLens\Findings\CredentialRedactor;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\Location;
use Pushery\SQLens\Findings\UndeterminedReason;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Rules\RuleDocumentationUrl;
use Pushery\SQLens\Rules\StabilityTier;
use Pushery\SQLens\Severity\Severity;
use Pushery\SQLens\Subjects\SchemaObjectType;
use Pushery\SQLens\Subjects\SubjectContext;
use Throwable;

/**
 * What is holding the locks the pending migration is about to ask for.
 *
 * An `ALTER TABLE` needs ACCESS EXCLUSIVE. A transaction that has been open on that table for
 * minutes turns the request into a QUEUE — and because PostgreSQL queues lock requests in order,
 * every read arriving behind the waiting ALTER waits too. The table stops answering while nothing
 * anywhere reports an error.
 *
 * Not every statement asks for that lock, and the report says what the statement really takes.
 * Adding a foreign key takes SHARE ROW EXCLUSIVE, which a transaction that only READ the table does
 * not delay, while one that wrote to it does; validating a constraint, like changing a maintenance
 * storage parameter such as `fillfactor`, takes SHARE UPDATE EXCLUSIVE, which no read and no write
 * delays. A `DROP INDEX` names only its index and takes ACCESS EXCLUSIVE
 * on the index's TABLE, which the catalog is asked for. A `REINDEX` takes SHARE on the table and
 * ACCESS EXCLUSIVE on each index it rebuilds, and a `REFRESH MATERIALIZED VIEW` ACCESS EXCLUSIVE
 * on the view, each unless it runs concurrently.
 *
 * `CREATE INDEX CONCURRENTLY` and `REINDEX … CONCURRENTLY` are the other shape and need their own
 * branch: they wait for ALL older transactions to finish, not only the ones on their own table. A
 * long analytics query on an unrelated schema delays them just as effectively, which is why
 * filtering blockers by target would report a clean instance for a build that cannot start.
 *
 * ## What the finding does and does not say
 *
 * It names a session id, its age, its state and the relation. It never quotes the query text: a
 * production statement carries literals, and a report that reproduces them has moved user data into
 * a file somebody pastes into a ticket.
 *
 * It is also not a verdict on the blocker. A long-running analytics query is a legitimate thing for
 * a database to be doing; what the report says is that a migration is about to collide with it. The
 * threshold is the activity reader's, and it is deliberately low for a deploy — five seconds is
 * unremarkable at noon and is exactly the thing to know about in the minute before a migration.
 *
 * @see https://www.postgresql.org/docs/18/explicit-locking.html
 */
final readonly class LockBlockerCheck implements PreflightCheck
{
    public const string ID = 'DEPLOY.PREFLIGHT.LOCK_BLOCKER';

    /**
     * Renamed from `…CONCURRENTLY_BLOCKER` on 2026-08-17, and the reason is architectural rather
     * than cosmetic.
     *
     * `DEPLOY.*` is the driver-NEUTRAL family, and its metadata lives in the core catalog. The core
     * may not carry engine vocabulary — an architecture test forbids the literal `CONCURRENTLY`
     * outside the two driver namespaces — so an id embedding that keyword could never be cataloged
     * there. It stayed uncataloged for exactly that reason and shipped a documentation link to
     * nothing.
     *
     * Renaming was free: the old spelling was in no registry, so no page resolved it and a baseline
     * naming it was already reported as unknown. The concept keeps its name in ordinary English; only
     * the SQL keyword is gone.
     */
    public const string CONCURRENTLY_ID = 'DEPLOY.PREFLIGHT.CONCURRENT_INDEX_BLOCKER';

    /**
     * The statement kinds that lock their target table, ACCESS EXCLUSIVE unless the statement itself
     * says otherwise: adding a foreign key takes SHARE ROW EXCLUSIVE, and validating a constraint or
     * changing a maintenance storage parameter SHARE UPDATE EXCLUSIVE ({@see self::lockTargets()}).
     *
     * Listed rather than derived from `downtime_class`: that axis answers what an operation costs,
     * and two operations with the same cost can take different locks. This is a claim about LOCKS.
     */
    private const array EXCLUSIVE_KINDS = [
        StatementKind::AlterTable,
        StatementKind::DropTable,
        StatementKind::TruncateTable,
        StatementKind::AddColumn,
        StatementKind::AlterColumn,
        StatementKind::DropColumn,
        StatementKind::AddConstraint,
        StatementKind::AddPrimaryKey,
        StatementKind::AddForeignKey,
        StatementKind::DropConstraint,
        StatementKind::Rename,
        // `VACUUM FULL` and `CLUSTER`, which hold ACCESS EXCLUSIVE on every table they name for the
        // whole rewrite.
        StatementKind::RebuildTable,
    ];

    /**
     * What the migration's lock on a relation is, weakest first, so a relation two statements name
     * keeps the stronger one. Only the first lets a reader's lock through; the others decide which
     * sentence the finding says.
     *
     * @var list<string>
     */
    private const array TAKES = [
        // Adding a foreign key: writers wait, readers carry on.
        'share_row_exclusive',
        // A REINDEX: SHARE on the table and ACCESS EXCLUSIVE on each index it rebuilds. A reader of
        // the table counts, because a query that used one of the indexes holds a lock on it, and the
        // reading names the table.
        'reindex',
        'access_exclusive',
        // A refresh of a materialized view, which only ever names the view.
        'refresh',
    ];

    public function id(): string
    {
        return self::ID;
    }

    public function appliesTo(string $driver): bool
    {
        return $driver === 'pgsql';
    }

    public function run(PreflightContext $context): CheckResult
    {
        // Nothing pending is not a quiet pass by accident — it is the honest one. A deploy with no
        // migrations collides with nothing, and reading the activity views to say so would spend
        // budget on a question nobody asked.
        if ($context->pending->isEmpty()) {
            return CheckResult::pass(self::ID);
        }

        if (! $context->activity instanceof ActivityReader) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::ActivityUnreadable,
                'this run has no activity reader, so what is holding locks on '
                .'the tables this migration is about to alter is unknown. That is not the same as '
                .'nothing holding them.',
            );
        }

        try {
            $targets = $this->lockTargets($context);
        } catch (Throwable $failure) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::ActivityUnreadable,
                'the catalog could not say which table a dropped or rebuilt index belongs to, so what is holding '
                .'locks on that table is unknown: '.new CredentialRedactor()->redact($failure->getMessage()),
            );
        }

        try {
            // The targets go IN, and that is what makes the branch below reachable. `relation` on a
            // long runner is filled only for relations the caller named — `pg_stat_activity` does not
            // carry one, so a reading asked without a focus comes back with every relation null and
            // the match below can never succeed however blocked the instance is.
            $snapshot = $context->activity->read(new ActivityRequest(array_map(strval(...), array_keys($targets)), $context->longRunningMs));
        } catch (Throwable $failure) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::ActivityUnreadable,
                'the activity views could not be read, so what is holding locks '
                .'on the target tables is unknown: '.new CredentialRedactor()->redact($failure->getMessage()),
            );
        }

        $findings = [];

        // Only the sessions of the database this migration runs in. One of another database holds no
        // lock on these tables, even where a database created from a template shares their relation
        // ids, and a concurrent build here does not wait for it. A session the reading could not
        // place is kept, so a fact the reader could not establish never lets a deploy through.
        $sessions = array_filter(
            $snapshot->longRunningSessions,
            static fn (LongRunningSession $session): bool => $session->inThisDatabase !== false,
        );

        foreach ($sessions as $session) {
            $blocked = $this->blockedTarget($session, $targets);

            if ($blocked !== null) {
                $findings[] = $this->blocker($context, $session, $blocked, $targets[$blocked]);
            }
        }

        // The CONCURRENTLY branch, and it is separate rather than a filter on the one above for the
        // reason that makes it worth having: a concurrent build waits for every older transaction of
        // its database, including ones on tables it never touches. Reporting only the blockers on its
        // own target would call an instance clean for a build that cannot start.
        //
        // An older transaction is a session holding a snapshot or a transaction id. An idle
        // connection outside a transaction holds neither, however long ago its last query started.
        $waitedFor = array_filter(
            $sessions,
            static fn (LongRunningSession $session): bool => $session->holdsBackTheHorizon !== false,
        );

        if ($this->hasConcurrentBuild($context) && $waitedFor !== []) {
            $findings[] = $this->concurrentBlocker($context, count($waitedFor));
        }

        if ($findings !== []) {
            return CheckResult::fail(self::ID, $findings);
        }

        // Nothing found, and the answer has to be EARNED. An activity reading that could not see
        // part of what it asked for produces the same empty list as a quiet server — so a pass off
        // the empty list alone would be the silent green this package exists to refuse. Retrofitted
        // from the MySQL sibling, where a disabled `performance_schema` instrument makes the trap
        // unmissable; the same trap exists here whenever a role may not read the activity views.
        if (! $snapshot->silenceIsTrustworthy()) {
            $gaps = array_map(
                static fn (CatalogSkip $skip): string => $skip->reference.' ('.$skip->reason->value.')',
                $snapshot->gaps(),
            );

            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::ActivityUnreadable,
                'the reading came back empty AND incomplete, so "no blocker" '
                .'cannot be told from "the view that would have reported one was withheld". What '
                .'was missing: '.($gaps === [] ? '(the reading did not say)' : implode('; ', $gaps)),
            );
        }

        return CheckResult::pass(self::ID);
    }

    /**
     * The relations the pending migration will lock, each with the lock it takes there.
     *
     * Read from the statements' own `targets`, which the capture already resolved. Parsing the SQL
     * here would be a second classification that can disagree with the one the report is built on.
     * The one exception is an index named alone, by a `DROP INDEX` or a `REINDEX INDEX`: its table is
     * asked of the catalog ({@see IndexTables}).
     *
     * @return array<string, string> relation => the lock taken there, one of {@see self::TAKES}
     */
    private function lockTargets(PreflightContext $context): array
    {
        $targets = [];
        $droppedIndexes = [];
        $reindexedIndexes = [];

        foreach ($context->pending->statements as $statement) {
            $concurrent = stripos($statement->canonicalSql ?? $statement->rawSql, 'concurrently') !== false;

            if ($statement->statementKind === StatementKind::DropIndex) {
                // `DROP INDEX CONCURRENTLY` takes no lock that blocks the table, so only the plain
                // form counts.
                if (! $concurrent) {
                    foreach ($statement->targets ?? [] as $target) {
                        if ($target->type === SchemaObjectType::Index) {
                            $droppedIndexes[] = $target->catalogName(new PgsqlCanonicalization);
                        }
                    }
                }

                continue;
            }

            // A concurrent REINDEX takes SHARE UPDATE EXCLUSIVE on the table, which no read and no
            // write delays; the branch for concurrent builds below is where it waits.
            if ($statement->statementKind === StatementKind::Reindex) {
                if (! $concurrent) {
                    foreach ($statement->targets ?? [] as $target) {
                        if ($target->type === SchemaObjectType::Index) {
                            $reindexedIndexes[] = $target->catalogName(new PgsqlCanonicalization);
                        } elseif ($target->type === SchemaObjectType::Table && $target->isSubject()) {
                            $this->take($targets, $target->catalogName(new PgsqlCanonicalization), 'reindex');
                        }
                    }
                }

                continue;
            }

            // A concurrent refresh takes EXCLUSIVE, which lets readers through, and a materialized
            // view has no writer of its own to delay it.
            if ($statement->statementKind === StatementKind::RefreshMaterializedView) {
                if (! $concurrent) {
                    foreach ($statement->targets ?? [] as $target) {
                        if ($target->type === SchemaObjectType::MaterializedView) {
                            $this->take($targets, $target->catalogName(new PgsqlCanonicalization), 'refresh');
                        }
                    }
                }

                continue;
            }

            if (! in_array($statement->statementKind, self::EXCLUSIVE_KINDS, true)) {
                continue;
            }

            // Validating a constraint or changing a maintenance storage parameter takes SHARE UPDATE
            // EXCLUSIVE, which a session holding a read or a write does not delay, so it is no target.
            if (ShareUpdateExclusiveAlter::only($statement->statementKind, $statement->canonicalSql ?? '')) {
                continue;
            }

            $take = $this->addsOnlyAForeignKey($statement) ? 'share_row_exclusive' : 'access_exclusive';

            foreach ($statement->targets ?? [] as $target) {
                // TABLES the statement ACTS ON, and both halves of that are load-bearing.
                //
                // A constraint is not a relation the activity views can report, so its name only
                // ever traveled here as dead weight. And a foreign key names a second table it
                // merely points at: PostgreSQL locks it SHARE ROW EXCLUSIVE, MySQL takes a shared
                // metadata lock on it, and neither is the lock this check reports on the table the
                // statement alters.
                //
                // The cost is named rather than hidden: a long transaction on the REFERENCED table
                // can still delay the statement, and this check does not look for that. Reporting
                // it needs a second, weaker claim, which is a feature and not a filter.
                if ($target->type !== SchemaObjectType::Table) {
                    continue;
                }
                if (! $target->isSubject()) {
                    continue;
                }
                // The name as the catalog holds it, schema-qualified when the migration wrote it so,
                // because that is what the activity views report a relation as and what the reader
                // compares with `relname`. The canonical form quotes `"Orders"`, which never equals
                // `Orders`, and a session holding that table went unreported.
                $this->take($targets, $target->catalogName(new PgsqlCanonicalization), $take);
            }
        }

        foreach (IndexTables::of($context->session, $droppedIndexes) as $table) {
            $this->take($targets, $table, 'access_exclusive');
        }

        foreach (IndexTables::of($context->session, $reindexedIndexes) as $table) {
            $this->take($targets, $table, 'reindex');
        }

        return $targets;
    }

    /**
     * Record the lock a statement takes on a relation, keeping the stronger of two.
     *
     * @param  array<string, string>  $targets
     */
    private function take(array &$targets, string $relation, string $take): void
    {
        $strength = array_flip(self::TAKES);

        if (! isset($targets[$relation]) || $strength[$take] > $strength[$targets[$relation]]) {
            $targets[$relation] = $take;
        }
    }

    /**
     * Whether the statement adds a foreign key and nothing else — the one `ALTER TABLE` form here that
     * takes SHARE ROW EXCLUSIVE rather than ACCESS EXCLUSIVE, and so lets readers through.
     *
     * A second action in the same statement takes its own lock, and the statement takes the stronger.
     */
    private function addsOnlyAForeignKey(CapturedStatement $statement): bool
    {
        return in_array($statement->statementKind, [StatementKind::AddConstraint, StatementKind::AddForeignKey], true)
            && $statement->actions === []
            && preg_match('/\bFOREIGN\s+KEY\b/i', $statement->canonicalSql ?? '') === 1;
    }

    /**
     * The first target this session holds a lock on that the migration's lock there has to wait for.
     *
     * ACCESS EXCLUSIVE waits for every held lock. SHARE ROW EXCLUSIVE waits for every one except a
     * reader's. A reading that tells no modes apart names one relation and nothing about the mode, so
     * that lock is taken to be in the way of everything, as it was before the modes were read.
     *
     * @param  array<string, string>  $targets  relation => the lock taken there, one of {@see self::TAKES}
     */
    private function blockedTarget(LongRunningSession $session, array $targets): ?string
    {
        $held = $session->heldModes !== []
            ? $session->heldModes
            : ($session->relation === null ? [] : [$session->relation => null]);

        foreach ($held as $relation => $mode) {
            $relation = (string) $relation;

            if (! array_key_exists($relation, $targets)) {
                continue;
            }

            if ($targets[$relation] !== 'share_row_exclusive' || $mode !== LockMode::Shared) {
                return $relation;
            }
        }

        return null;
    }

    /** Whether anything in the pending set builds or rebuilds an index concurrently. */
    private function hasConcurrentBuild(PreflightContext $context): bool
    {
        foreach ($context->pending->statements as $statement) {
            if (! in_array($statement->statementKind, [StatementKind::CreateIndex, StatementKind::Reindex], true)) {
                continue;
            }

            // Read off the SQL rather than off a flag, because `CONCURRENTLY` is not a separate
            // statement kind — it is a modifier on the same one, and the classification does not
            // split them.
            if (stripos($statement->canonicalSql ?? $statement->rawSql, 'concurrently') !== false) {
                return true;
            }
        }

        return false;
    }

    private function blocker(PreflightContext $context, LongRunningSession $session, string $relation, string $take): Finding
    {
        $collision = match ($take) {
            'share_row_exclusive' => 'this deploy is about to add a foreign key, which takes a SHARE ROW EXCLUSIVE lock on that '
                .'table. The statement will not fail — it will QUEUE, and every write arriving behind it '
                .'queues too, while reads carry on. Saves stop while nothing reports an error.',
            'reindex' => 'this deploy is about to rebuild indexes of that table without CONCURRENTLY, which takes a '
                .'SHARE lock on the table and an ACCESS EXCLUSIVE lock on each index it rebuilds. The statement '
                .'will not fail — it will QUEUE, and every write arriving behind it queues too, and so does '
                .'every read that uses one of those indexes. Saves stop while nothing reports an error.',
            'refresh' => 'this deploy is about to refresh that materialized view without CONCURRENTLY, which takes an '
                .'ACCESS EXCLUSIVE lock on it. The statement will not fail — it will QUEUE, and every read of '
                .'the view arriving behind it queues too. The view stops answering while nothing reports an '
                .'error.',
            default => 'this deploy is about to take an ACCESS EXCLUSIVE lock on that table. The statement will '
                .'not fail — it will QUEUE, and because PostgreSQL grants lock requests in order, every '
                .'read arriving behind it queues too. The table stops answering while nothing reports '
                .'an error.',
        };

        return $this->finding(
            $context,
            self::ID,
            $relation,
            sprintf(
                'Session %s has been %s on `%s` for %.1F s, and %s Nothing here says that session is '
                .'wrong to be running; it says the migration is about to collide with it.',
                $session->session,
                $session->state,
                $relation,
                $session->runningForMs / 1000,
                $collision,
            ),
            Severity::High,
        );
    }

    private function concurrentBlocker(PreflightContext $context, int $sessions): Finding
    {
        return $this->finding(
            $context,
            self::CONCURRENTLY_ID,
            'concurrent index build',
            sprintf(
                'This deploy builds an index CONCURRENTLY, and %d session(s) of this database that '
                .'hold a snapshot or a transaction id have been running longer than the threshold — '
                .'on ANY table. A concurrent build waits for every older transaction of its database '
                .'to finish, not only the ones touching its own table, so a long query on an unrelated '
                .'schema delays it just as effectively. An idle connection outside a transaction holds '
                .'neither and is not counted. The build does not fail; it sits there, holding a SHARE '
                .'UPDATE EXCLUSIVE lock for as long as the oldest of them lives.',
                $sessions,
            ),
            Severity::Medium,
        );
    }

    private function finding(
        PreflightContext $context,
        string $ruleId,
        string $object,
        string $message,
        Severity $severity,
    ): Finding {
        return Finding::fail(
            ruleId: $ruleId,
            messagePrefix: DeployNotice::MESSAGE_PREFIX,
            message: $message,
            location: Location::inCatalog($context->driver, $context->connection, $object, SchemaObjectType::Table),
            category: Category::Safety,
            level: Level::Capturable,
            stability: StabilityTier::Stable,
            documentationUrl: RuleDocumentationUrl::for($ruleId),
            context: new SubjectContext(driver: $context->driver, profile: $context->profile, strictTools: false),
            severity: $severity,
        )->withDowntimeClass(
            // `blocking`, and here the axis says exactly what it means: the whole finding is about a
            // queue forming behind a lock request.
            DowntimeClass::Blocking,
        );
    }
}
