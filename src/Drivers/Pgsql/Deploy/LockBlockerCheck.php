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
use Pushery\SQLens\Deploy\DescendantReach;
use Pushery\SQLens\Deploy\PreflightContext;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\ShareUpdateExclusiveAlter;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\TriggerPolicyOrRule;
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
 * Adding a foreign key or a trigger takes SHARE ROW EXCLUSIVE, and building an index SHARE. A
 * transaction that only read the table delays neither, while one that wrote to it delays both.
 * Validating a constraint, like changing a maintenance storage parameter such as `fillfactor`, takes
 * SHARE UPDATE EXCLUSIVE, which no read and no write delays. A `DROP INDEX` names only its index and
 * takes ACCESS EXCLUSIVE on the table of the index, which the catalog is asked for. A `TRUNCATE …
 * CASCADE` takes it on every table that references an emptied one as well, and the catalog says which
 * those are. A `REINDEX` takes SHARE on the table and ACCESS EXCLUSIVE on each index it rebuilds, and
 * a `REFRESH MATERIALIZED VIEW` ACCESS EXCLUSIVE on the view, each unless it runs concurrently.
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
     * keeps the stronger one. Each decides which sentence the finding says.
     *
     * @var list<string>
     */
    private const array TAKES = [
        ...self::LETS_READERS_THROUGH,
        // A REINDEX: SHARE on the table and ACCESS EXCLUSIVE on each index it rebuilds. A reader of
        // the table counts, because a query that used one of the indexes holds a lock on it, and the
        // reading names the table.
        'reindex',
        // The CASCADE of a TRUNCATE: ACCESS EXCLUSIVE on a table the statement does not name, so a
        // statement that does name it decides the sentence.
        'cascade',
        'access_exclusive',
        // A refresh of a materialized view, which only ever names the view.
        'refresh',
    ];

    /**
     * The locks a reader's does not delay: writers wait, readers carry on. SHARE for an index build, SHARE
     * ROW EXCLUSIVE for a new trigger and for a foreign key.
     *
     * @var list<string>
     */
    private const array LETS_READERS_THROUGH = ['create_index', 'create_trigger', 'share_row_exclusive'];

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
            [$targets, $above] = $this->lockTargets($context);
        } catch (Throwable $failure) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::ActivityUnreadable,
                'the catalog could not say which table a dropped or rebuilt index belongs to, which tables '
                .'the CASCADE of a TRUNCATE goes on to, or which partitions and heirs the tables of the pending '
                .'statements have, so what is holding locks on them is unknown: '
                .new CredentialRedactor()->redact($failure->getMessage()),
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
                $findings[] = $this->blocker($context, $session, $blocked, $targets[$blocked], $above[$blocked] ?? null);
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
     * The table an `ATTACH PARTITION` or a `DETACH PARTITION` names in its clause is no target there and
     * is read from the statement ({@see LockReach::namedPartition()}). Three kinds of table are named by no
     * statement and asked of the catalog: the one an index belongs to that a `DROP INDEX` or a
     * `REINDEX INDEX` names alone ({@see IndexTables}), those the `CASCADE` of a `TRUNCATE` goes on to
     * ({@see TruncatedTables}), and those below a table a statement names ({@see TablesBelow}).
     *
     * The strongest lock taken on a table counts, under the spelling the migration writes it in. A table the
     * statements write with its schema and without it stands here under both, and so can one the catalog
     * answers with its schema, that of a dropped index or one a `CASCADE` goes on to, beside a statement
     * that writes it without. {@see self::blockedTarget()} takes the stronger lock of the two, and a table
     * below a named one joins the spelling that already carries the strongest.
     *
     * @return array{array<string, string>, array<string, string>} relation => the lock taken there, one of
     *                                                             {@see self::TAKES}, and relation => what the
     *                                                             finding says about how the lock gets there
     */
    private function lockTargets(PreflightContext $context): array
    {
        $targets = [];
        $below = [];
        $droppedIndexes = [];
        $reindexedIndexes = [];

        foreach ($context->pending->statements as $statement) {
            $concurrent = stripos($statement->judgedSql() ?? $statement->rawSql, 'concurrently') !== false;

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
                            $this->goBelow($below, $target->catalogName(new PgsqlCanonicalization), 'reindex', LockReach::of($statement, $target->qualifiedName()));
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

            // A build that is not concurrent takes SHARE on its table. The concurrent one waits in the branch
            // for concurrent builds.
            if ($statement->statementKind === StatementKind::CreateIndex) {
                if (! $concurrent) {
                    foreach ($statement->targets ?? [] as $target) {
                        if ($target->type === SchemaObjectType::Table && $target->isSubject()) {
                            $this->take($targets, $target->catalogName(new PgsqlCanonicalization), 'create_index');
                            $this->goBelow($below, $target->catalogName(new PgsqlCanonicalization), 'create_index', LockReach::of($statement, $target->qualifiedName()));
                        }
                    }
                }

                continue;
            }

            $named = TriggerPolicyOrRule::read($statement->statementKind, $statement->judgedSql() ?? '');

            if ($named instanceof TriggerPolicyOrRule) {
                $take = $named->letsReadersThrough ? 'create_trigger' : 'access_exclusive';
                $this->take($targets, $named->catalogName(), $take);
                $this->goBelow($below, $named->catalogName(), $take, LockReach::of($statement, $named->table));

                continue;
            }

            if (! in_array($statement->statementKind, self::EXCLUSIVE_KINDS, true)) {
                continue;
            }

            // Validating a constraint or changing a maintenance storage parameter takes SHARE UPDATE
            // EXCLUSIVE, which a session holding a read or a write does not delay, so it is no target.
            if (ShareUpdateExclusiveAlter::only($statement->statementKind, $statement->judgedSql() ?? '')) {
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
                $this->goBelow($below, $target->catalogName(new PgsqlCanonicalization), $take, LockReach::of($statement, $target->qualifiedName()));
            }

            // Attaching and detaching lock the table in the clause, and its partitions, ACCESS EXCLUSIVE.
            $partition = LockReach::namedPartition($statement);

            if ($partition !== null) {
                $this->take($targets, $partition, 'access_exclusive');
                $this->goBelow($below, $partition, 'access_exclusive', [DescendantReach::toPartitions()]);
            }
        }

        // Every table the migration names, in the spelling it writes, whatever lock that statement takes there.
        $written = array_fill_keys([...array_keys($targets), ...$this->namedTables($context->pending->statements)], true);
        // The locks those statements take there themselves, before the catalog adds any.
        $ownLocks = $targets;

        // An index of a partitioned table has one in every partition, and it is dropped and rebuilt with those.
        foreach (IndexTables::of($context->session, $droppedIndexes) as $table) {
            $this->take($targets, $table, 'access_exclusive');
            $this->goBelow($below, $table, 'access_exclusive', [DescendantReach::toPartitions()], byIndex: true);
        }

        foreach (IndexTables::of($context->session, $reindexedIndexes) as $table) {
            $this->take($targets, $table, 'reindex');
            $this->goBelow($below, $table, 'reindex', [DescendantReach::toPartitions()], byIndex: true);
        }

        foreach (TruncatedTables::reachedByCascade($context->session, $context->pending->statements) as $table) {
            $this->take($targets, $table, 'cascade');
        }

        // Last, so that a table a statement names keeps the sentence about that statement where it takes as
        // strong a lock, whether the statement writes it with its schema or without.
        $above = [];

        foreach ($below as ['take' => $take, 'reach' => $reach, 'byIndex' => $byIndex, 'tables' => $tables]) {
            foreach (TablesBelow::of($context->session, $tables, $reach) as $relation => $found) {
                $names = $found['bare'] === null ? [$relation] : [$relation, $found['bare']];
                $spelled = array_find($names, static fn (string $name): bool => isset($written[$name]));
                // A spelling that carries a lock, the stronger one of two, goes before one a statement only writes.
                $locked = array_values(array_filter($names, static fn (string $name): bool => isset($targets[$name])));
                $name = $this->strongest($locked, $targets) ?? $spelled ?? $relation;

                // Two takes can be one lock, as a new trigger's and a foreign key's are, which `take()` tells apart.
                if (isset($ownLocks[$name]) && $this->lockOnTable($ownLocks[$name]) >= $this->lockOnTable($take)) {
                    continue;
                }

                if ($this->take($targets, $name, $take)) {
                    $above[$name] = $this->reachedFrom($found['above'], $written, $reach, $byIndex, $spelled !== null);
                }
            }
        }

        return [$targets, $above];
    }

    /**
     * The tables the statements name, as the catalog holds them.
     *
     * @param  list<CapturedStatement>  $statements
     * @return list<string>
     */
    private function namedTables(array $statements): array
    {
        $tables = [];

        foreach ($statements as $statement) {
            $targets = $statement->targets ?? [];

            foreach ($statement->actions as $action) {
                $targets = [...$targets, ...$action->targets];
            }

            foreach ($targets as $target) {
                if ($target->type === SchemaObjectType::Table) {
                    $tables[] = $target->catalogName(new PgsqlCanonicalization);
                }
            }
        }

        return $tables;
    }

    /**
     * What a finding says about a table whose lock comes from above: which table the migration names there,
     * and which of the tables below that one take its lock.
     *
     * @param  non-empty-list<string>  $above  the names of the table it is below, the one with the schema first
     * @param  array<string, true>  $written  the tables the migration names
     * @param  bool  $byIndex  whether the statement there names an index of that table, and not the table
     * @param  bool  $writtenToo  whether the migration itself names, elsewhere, the table the finding is about
     */
    private function reachedFrom(array $above, array $written, DescendantReach $reach, bool $byIndex, bool $writtenToo): string
    {
        $table = array_find($above, static fn (string $name): bool => isset($written[$name])) ?? $above[0];
        $tables = match (true) {
            $reach->directlyBelow => "directly below `{$table}`.",
            $reach->partitionsAlone => "below `{$table}`, its partitions.",
            default => "below `{$table}`, its partitions and the tables that inherit from it.",
        };

        $source = $byIndex ? "an index of `{$table}`" : "`{$table}`";
        $lead = $writtenToo
            ? " That lock comes from the statement about {$source}"
            : " The migration names {$source} and not that table";

        return "{$lead}: PostgreSQL takes the same lock on the tables {$tables}";
    }

    /**
     * Record the lock a statement takes on a relation, keeping the stronger of two, and say whether it is the one kept.
     *
     * @param  array<string, string>  $targets
     */
    private function take(array &$targets, string $relation, string $take): bool
    {
        $strength = array_flip(self::TAKES);

        if (isset($targets[$relation]) && $strength[$take] <= $strength[$targets[$relation]]) {
            return false;
        }

        $targets[$relation] = $take;

        return true;
    }

    /**
     * How strong the lock of a take is on the table itself, the higher the stronger.
     *
     * A REINDEX takes SHARE on the table and ACCESS EXCLUSIVE on each index it rebuilds, and a reader of the table
     * waits for it too, so it counts as stronger than the three that let readers through and as weaker than
     * ACCESS EXCLUSIVE on the table.
     */
    private function lockOnTable(string $take): int
    {
        return match ($take) {
            // SHARE.
            'create_index' => 1,
            // SHARE ROW EXCLUSIVE.
            'create_trigger', 'share_row_exclusive' => 2,
            'reindex' => 3,
            // ACCESS EXCLUSIVE: `cascade`, `access_exclusive` and `refresh`.
            default => 4,
        };
    }

    /**
     * Note that a statement takes the lock of a table on the tables below it too, so that the catalog is asked once
     * for all tables with the same lock and reach, those a statement names apart from those of an index it names.
     *
     * @param  array<string, array{take: string, reach: DescendantReach, byIndex: bool, tables: non-empty-list<string>}>  $below
     * @param  list<DescendantReach>  $reaches
     * @param  bool  $byIndex  whether the statement names an index of the table, and not the table
     */
    private function goBelow(array &$below, string $table, string $take, array $reaches, bool $byIndex = false): void
    {
        foreach ($reaches as $reach) {
            $key = $take.' on '.$reach->sortKey().($byIndex ? ' by an index' : '');
            $below[$key] = ['take' => $take, 'reach' => $reach, 'byIndex' => $byIndex, 'tables' => [...$below[$key]['tables'] ?? [], $table]];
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
            && preg_match('/\bFOREIGN\s+KEY\b/i', $statement->judgedSql() ?? '') === 1;
    }

    /**
     * The target this session holds a lock on that the migration's lock there has to wait for, and of several
     * the one the migration locks most strongly.
     *
     * A table the migration writes two ways is a target under each, and a lock on it is reported under both
     * names, so the finding says what the stronger of the two statements does.
     *
     * ACCESS EXCLUSIVE waits for every held lock. SHARE and SHARE ROW EXCLUSIVE wait for every one except
     * a reader's. SHARE would let another SHARE through as well, which the reading does not tell from
     * the modes above it, so a second index build on one table counts. A reading that tells no modes
     * apart names one relation and nothing about the mode, so that lock is taken to be in the way of
     * everything, as it was before the modes were read.
     *
     * @param  array<string, string>  $targets  relation => the lock taken there, one of {@see self::TAKES}
     */
    private function blockedTarget(LongRunningSession $session, array $targets): ?string
    {
        $held = $session->heldModes !== []
            ? $session->heldModes
            : ($session->relation === null ? [] : [$session->relation => null]);
        $inTheWay = [];

        foreach ($held as $relation => $mode) {
            $relation = (string) $relation;

            if (! array_key_exists($relation, $targets)) {
                continue;
            }

            if ($mode !== LockMode::Shared || ! in_array($targets[$relation], self::LETS_READERS_THROUGH, true)) {
                $inTheWay[] = $relation;
            }
        }

        return $this->strongest($inTheWay, $targets);
    }

    /**
     * The name with the strongest lock of the migration, the first of them where two are as strong.
     *
     * @param  list<string>  $names  each a target
     * @param  array<string, string>  $targets  relation => the lock taken there, one of {@see self::TAKES}
     */
    private function strongest(array $names, array $targets): ?string
    {
        $strength = array_flip(self::TAKES);
        usort($names, static fn (string $one, string $other): int => $strength[$targets[$other]] <=> $strength[$targets[$one]]);

        return $names[0] ?? null;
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
            if (stripos($statement->judgedSql() ?? $statement->rawSql, 'concurrently') !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  string|null  $above  what the finding adds where the lock it reports comes from a table above the
     *                              relation, or null where it does not come from one
     */
    private function blocker(PreflightContext $context, LongRunningSession $session, string $relation, string $take, ?string $above): Finding
    {
        $writesWait = ' The statement will not fail — it will QUEUE, and every write arriving behind it '
            .'queues too, while reads carry on. Saves stop while nothing reports an error.';

        $collision = match ($take) {
            'create_index' => 'this deploy is about to build an index on that table without CONCURRENTLY, which '
                .'takes a SHARE lock on it.'.$writesWait,
            'create_trigger' => 'this deploy is about to create a trigger on that table, which takes a SHARE ROW '
                .'EXCLUSIVE lock on it.'.$writesWait,
            'share_row_exclusive' => 'this deploy is about to add a foreign key, which takes a SHARE ROW EXCLUSIVE lock on that '
                .'table.'.$writesWait,
            'reindex' => 'this deploy is about to rebuild indexes of that table without CONCURRENTLY, which takes a '
                .'SHARE lock on the table and an ACCESS EXCLUSIVE lock on each index it rebuilds. The statement '
                .'will not fail — it will QUEUE, and every write arriving behind it queues too, and so does '
                .'every read that uses one of those indexes. Saves stop while nothing reports an error.',
            'cascade' => 'this deploy is about to empty that table as well: a TRUNCATE with CASCADE goes on to '
                .'every table that references an emptied one, and takes an ACCESS EXCLUSIVE lock on each. The '
                .'statement will not fail — it will QUEUE, and because PostgreSQL grants lock requests in order, '
                .'every read arriving behind it queues too. The table stops answering while nothing reports '
                .'an error.',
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
                'Session %s has been %s on `%s` for %.1F s, and %s%s Nothing here says that session is '
                .'wrong to be running; it says the migration is about to collide with it.',
                $session->session,
                $session->state,
                $relation,
                $session->runningForMs / 1000,
                $collision,
                $above ?? '',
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
