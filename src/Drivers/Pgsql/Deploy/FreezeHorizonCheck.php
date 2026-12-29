<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Capture\CapturedStatement;
use Pushery\SQLens\Categories\Category;
use Pushery\SQLens\Contracts\PreflightCheck;
use Pushery\SQLens\Deploy\CheckResult;
use Pushery\SQLens\Deploy\DeployNotice;
use Pushery\SQLens\Deploy\PreflightContext;
use Pushery\SQLens\Drivers\Pgsql\Canonical\PgsqlCanonicalization;
use Pushery\SQLens\Drivers\Pgsql\Catalog\ApplicationSearchPath;
use Pushery\SQLens\Drivers\Pgsql\Catalog\FreezeThreshold;
use Pushery\SQLens\Drivers\Pgsql\PgTypeChangeMatrix;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\ColumnTypeChange;
use Pushery\SQLens\Drivers\Pgsql\Rules\Support\TriggerPolicyOrRule;
use Pushery\SQLens\Drivers\Pgsql\TypeChangeImpact;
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
 * A table close enough to its freeze horizon that an anti-wraparound vacuum will stand in the way.
 *
 * ## Why this is a DEPLOY question and not a monitoring one
 *
 * An ordinary autovacuum YIELDS: ask for a conflicting lock and it cancels itself, and the `ALTER
 * TABLE` behind it proceeds. **An autovacuum running to prevent wraparound does not.** It holds its
 * lock to the end, because the alternative is a cluster that stops accepting writes. On a large
 * table that is hours, and from the outside it looks like a lock nobody holds: `pg_locks` shows the
 * waiter, the holder is a background worker, and the deploy does not move.
 *
 * "Can this DDL run right now" is the question the preflight exists to answer, and the freeze
 * horizon is one of the few answers to it that the instance can give in advance.
 *
 * ## two clocks, and the second one is the one nobody watches
 *
 * PostgreSQL counts two horizons, and either one stops the cluster when it runs out:
 *
 * - **Transaction ids**, consumed by writing. `age(relfrozenxid)` against `autovacuum_freeze_max_age`.
 * - **Multixacts**, consumed by LOCKING. A multixact is created as soon as more than one transaction
 *   locks the same row, which is the ordinary state of a foreign-key check and of every
 *   an explicit row lock taken in a `SELECT`. `mxid_age(relminmxid)` against
 *   `autovacuum_multixact_freeze_max_age`.
 *
 * A lock-heavy table can be spotless on the first clock and be the table that stops the cluster. The
 * two have separate thresholds and are advanced separately, so this check reads both and reports
 * whichever is closer.
 *
 * ## The thresholds come from the SERVER
 *
 * `autovacuum_freeze_max_age` is tunable and frequently tuned — a busy instance raises it, a managed
 * provider may ship its own default. A check holding an age against a hard-coded 200 million would
 * be wrong in both directions on such an instance, with nothing to show it. `current_setting()` asks.
 *
 * A table can carry its own `autovacuum_freeze_max_age` in `reloptions`, and autovacuum takes the
 * lower of it and the cluster's: a table's own value can only move the line closer. So the threshold
 * each table is measured against is that lower one ({@see FreezeThreshold}). Against the cluster's
 * alone, such a table read further from its horizon than the launcher sees it, which is the
 * direction that stays silent.
 *
 * ## Why a running vacuum is never "cancel it"
 *
 * `pg_cancel_backend()` on an anti-wraparound worker buys nothing: the launcher starts it again
 * within `autovacuum_naptime`, and the horizon is closer than it was. Worse, every cancellation
 * throws away the work already done. So the finding names it, reports its progress from
 * `pg_stat_progress_vacuum`, and says to wait — which is the advice that is actually cheaper.
 *
 * @see https://www.postgresql.org/docs/18/routine-vacuuming.html
 */
final readonly class FreezeHorizonCheck implements PreflightCheck
{
    public const string ID = 'DEPLOY.PREFLIGHT.FREEZE_HORIZON';

    /**
     * The statement kinds whose lock an anti-wraparound worker's SHARE UPDATE EXCLUSIVE conflicts with.
     *
     * Wider than the set the lock-blocker check reasons about, because the holder here is a vacuum and
     * not an application session: SHARE UPDATE EXCLUSIVE conflicts with itself. Measured on 18.4
     * against a held SHARE UPDATE EXCLUSIVE, `CREATE INDEX`, `CREATE INDEX CONCURRENTLY`, `DROP INDEX`
     * and `DROP INDEX CONCURRENTLY` each waited, while an `INSERT` and a `SELECT` ran. `VALIDATE
     * CONSTRAINT`, a SHARE UPDATE EXCLUSIVE `ALTER TABLE`, waits behind the worker as well. A `DROP
     * INDEX` and a `REINDEX INDEX` name only their index, so its table is asked of the catalog
     * ({@see IndexTables}), and so are the tables the `CASCADE` of a `TRUNCATE` goes on to
     * ({@see TruncatedTables}). A statement about a trigger, a policy or a rule conflicts as well and has
     * no kind of its own, so it is read beside this list ({@see TriggerPolicyOrRule}).
     *
     * @var list<StatementKind>
     */
    private const array CONFLICTING_KINDS = [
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
        StatementKind::CreateIndex,
        // `VACUUM FULL` and `CLUSTER`, whose ACCESS EXCLUSIVE conflicts with every other lock, the
        // worker's included.
        StatementKind::RebuildTable,
        // A `REINDEX` takes SHARE on its table and a concurrent one SHARE UPDATE EXCLUSIVE, and a
        // refresh ACCESS EXCLUSIVE on its view and a concurrent one EXCLUSIVE: all four conflict
        // with the worker's lock. A `REINDEX INDEX` names only its index, whose table the catalog
        // answers, and a refresh names the view, which keeps freeze clocks of its own.
        StatementKind::Reindex,
        StatementKind::RefreshMaterializedView,
    ];

    /** Report from here: at the threshold the launcher starts an anti-wraparound worker. */
    private const float AT_THRESHOLD = 1.0;

    /** …and from here, because it will start during a window of any length. */
    private const float NEAR_THRESHOLD = 0.9;

    public function id(): string
    {
        return self::ID;
    }

    public function appliesTo(string $driver): bool
    {
        // PostgreSQL only, and the reason is that InnoDB has no visible freeze horizon rather than
        // that nobody wrote the MySQL half. Its counterpart is purge lag, which is a different
        // measurement against a different failure, and whether that earns a check of its own is its
        // own question.
        return $driver === 'pgsql';
    }

    public function run(PreflightContext $context): CheckResult
    {
        // Nothing pending is the honest pass: this check is about the tables a run is ABOUT to lock,
        // and a deploy with no statements locks nothing.
        if ($context->pending->isEmpty()) {
            return CheckResult::pass(self::ID);
        }

        $targets = $this->lockedTables($context);
        $indexesNamedAlone = $this->indexesNamedAlone($context);

        if ($targets === [] && $indexesNamedAlone === []) {
            return CheckResult::pass(self::ID);
        }

        try {
            $cascaded = TruncatedTables::reachedByCascade($context->session, $context->pending->statements);
            $targets = array_values(array_unique([...$targets, ...IndexTables::of($context->session, $indexesNamedAlone), ...$cascaded]));

            if ($targets === []) {
                // Only indexes the catalog does not know yet: nothing this run drops or rebuilds exists
                // to be vacuumed.
                return CheckResult::pass(self::ID);
            }

            $ages = $this->ages($context, $targets);
            $running = $this->runningAntiWraparound($context);
        } catch (Throwable $failure) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::FreezeHorizonUnreadable,
                'how close these tables are to their freeze horizon is '
                .'unknown, so whether an anti-wraparound vacuum will stand in front of this deploy '
                .'cannot be said. A managed database commonly withholds these views: '
                .new CredentialRedactor()->redact($failure->getMessage()),
            );
        }

        $findings = [];

        foreach ($ages as $row) {
            $finding = $this->findingFor($context, $row, $running, $cascaded, $this->rewritesAnything($context));

            if ($finding instanceof Finding) {
                $findings[] = $finding;
            }
        }

        if ($findings !== []) {
            // The age axis answered, and it answered with something. That is a verdict about these
            // tables whether or not a vacuum is visible, so it is reported as one — the check does
            // not become undetermined because half of it was masked. {@see self::message()} carries
            // the caveat into the finding itself.
            return CheckResult::fail(self::ID, $findings);
        }

        // Asked only here, and only now: the answer can change nothing while there are findings, and
        // a query bought for an answer nobody reads is a query on somebody's production instance at
        // the moment before a deploy.
        try {
            $vacuumVisible = $this->seesForeignSessions($context);
        } catch (Throwable $failure) {
            return CheckResult::undetermined(
                self::ID,
                UndeterminedReason::FreezeHorizonUnreadable,
                'whether this role can see other sessions could not be established, so an empty '
                .'vacuum reading cannot be read as "none running": '
                .new CredentialRedactor()->redact($failure->getMessage()),
            );
        }

        // Nothing found is only a pass if both axes answered. The age axis reads `pg_class` and
        // is readable by anyone; the vacuum axis reads `pg_stat_activity`, which masks foreign rows
        // for a role without `pg_read_all_stats` rather than refusing them — so it comes back empty,
        // without an error, and "no anti-wraparound vacuum is running" cannot be told from "I may
        // not see one". Reporting a pass there is the silent null this package refuses everywhere,
        // here in a deploy gate.
        return $vacuumVisible
            ? CheckResult::pass(self::ID)
            : CheckResult::undetermined(
                self::ID,
                UndeterminedReason::VacuumActivityNotVisible,
                'none of the tables this deploy locks is near its freeze horizon, and that half is '
                .'answered. Whether an anti-wraparound autovacuum is already running on one of them '
                .'is not: this role does not hold pg_read_all_stats, so PostgreSQL masks other '
                .'sessions in pg_stat_activity and the reading comes back empty rather than '
                .'refused. Grant pg_read_all_stats to the role this check runs as, or read the '
                .'result as "the age clocks are fine, the vacuum question was not asked".',
            );
    }

    /**
     * Both clocks for the tables this run will lock, against the thresholds the SERVER carries.
     *
     * A partitioned table is read through its partitions. It has no storage, so its `relfrozenxid` and
     * `relminmxid` are 0, and for an id of 0 both `age()` and `mxid_age()` answer 2147483647:
     * read at the parent, a partitioned table would stand past every threshold however
     * young its partitions are. A lock on the parent reaches each partition, and a vacuum runs on a
     * partition, so each partition at the bottom of the tree is a row of its own, held against its own
     * threshold and named with the table the run locks.
     *
     * @param  list<string>  $targets
     * @return list<object>
     */
    #[RawSql(reason: 'reads pg_class, the leaves of pg_partition_tree and current_setting for both freeze clocks; an age and a cluster threshold are server facts with no model equivalent')]
    private function ages(PreflightContext $context, array $targets): array
    {
        $placeholders = implode(', ', array_fill(0, count($targets), '?'));

        $rows = $context->session->read(static fn (Connection $db): array => $db->select(
            'select n.nspname || \'.\' || c.relname as relation,'
            .' t.relation as locked_table,'
            // A freeze field of 0 belongs to a relation without storage and is no age: `age()` and
            // `mxid_age()` answer 2147483647 for it, which reads as past every threshold.
            .' case when c.relfrozenxid = \'0\'::xid then null else age(c.relfrozenxid) end as xid_age,'
            // `mxid_age` rather than `age` on relminmxid: multixact ids live in their own counter,
            // and `age()` would measure them against the transaction one. The two are unrelated
            // numbers that both look like plausible ages.
            .' case when c.relminmxid = \'0\'::xid then null else mxid_age(c.relminmxid) end as mxid_age,'
            .' '.FreezeThreshold::effective('c', FreezeThreshold::TRANSACTIONS).' as xid_threshold,'
            .' '.FreezeThreshold::effective('c', FreezeThreshold::MULTIXACTS).' as mxid_threshold'
            .' from (select p.oid, p.relkind, pn.nspname || \'.\' || p.relname as relation'
            .' from pg_class p'
            .' join pg_namespace pn on pn.oid = p.relnamespace'
            // Ordinary tables, partitioned tables and materialized views, as the run names them.
            .' where p.relkind in (\'r\', \'m\', \'p\')'
            // A target keeps the qualification its migration wrote, and `Schema::table('orders', …)`
            // writes none. The bare arm asks the server whether an unqualified reference would find
            // the table, which is `search_path` resolved by the server itself. A qualified target
            // never equals a bare `relname` and a bare one never equals the composed name, so every
            // target is offered to both comparisons.
            .' and (pn.nspname || \'.\' || p.relname in ('.$placeholders.')'
            .' or (p.relname in ('.$placeholders.') and '.ApplicationSearchPath::visible('p').'))) t'
            // The table itself, or for a partitioned one the partitions at the bottom of its tree,
            // which its lock reaches. A partitioned table in the middle of the tree has no storage.
            .' cross join lateral (select t.oid as relid where t.relkind <> \'p\''
            .' union all'
            .' select tree.relid::oid from pg_catalog.pg_partition_tree(t.oid) tree'
            .' where t.relkind = \'p\' and tree.isleaf) leaf'
            .' join pg_class c on c.oid = leaf.relid'
            .' join pg_namespace n on n.oid = c.relnamespace'
            // A foreign table can be a partition, and it has no freeze clock either.
            .' where c.relkind in (\'r\', \'m\')'
            .' order by relation, locked_table',
            [...$targets, ...$targets],
        ));

        $objects = [];

        foreach ($rows as $row) {
            $object = (object) $row;

            // A partition the run locks by its own name and through its parent is one table to vacuum.
            $objects[$this->text($object, 'relation')] ??= $object;
        }

        return array_values($objects);
    }

    /**
     * Whether this role sees other sessions in `pg_stat_activity` — the question an empty reading
     * from {@see self::runningAntiWraparound()} cannot answer for itself.
     *
     * `pg_has_role` on `pg_read_all_stats`, deliberately not `has_table_privilege` on the view.
     * The view is readable by PUBLIC, which is exactly why nothing throws: PostgreSQL masks foreign
     * rows instead of refusing them. So the question is not "may I read it" — I may — but "do
     * foreign sessions appear in what I read".
     *
     * Measured on 18.4 with a role holding only CONNECT: two foreign sessions present, both with
     * `query` reading `<insufficient privilege>`, and the vacuum filter matching none of them. No
     * exception anywhere on that path.
     *
     * A superuser answers true through role membership, so the check does not need a second arm
     * for it.
     */
    #[RawSql(reason: 'asks pg_has_role about pg_read_all_stats; whether this role sees foreign sessions is a server fact with no model equivalent')]
    private function seesForeignSessions(PreflightContext $context): bool
    {
        $row = $context->session->read(static fn (Connection $db): array => $db->select(
            "select pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') as visible",
        ));

        return ($row[0] ?? null) !== null && (bool) ((array) $row[0])['visible'];
    }

    /**
     * The anti-wraparound vacuums running right now, by relation.
     *
     * Recognized from the worker's own `query` text, which is how PostgreSQL says it: an autovacuum
     * running for this reason appends `(to prevent wraparound)`. There is no column for it — the
     * progress view reports the phase and the blocks, not why the vacuum started.
     *
     * @return array<string, object> relation => its progress row
     */
    #[RawSql(reason: 'reads pg_stat_progress_vacuum joined to pg_stat_activity; a running autovacuum and its progress are server facts with no model equivalent')]
    private function runningAntiWraparound(PreflightContext $context): array
    {
        $rows = $context->session->read(static fn (Connection $db): array => $db->select(
            'select n.nspname || \'.\' || c.relname as relation, p.phase,'
            .' p.heap_blks_scanned, p.heap_blks_total'
            .' from pg_stat_progress_vacuum p'
            // Keyed by schema and name, as the age rows are. A relid cast to regclass is written the
            // way the search path needs the name, so a table in `public` would come back bare and
            // never meet its own age row.
            .' join pg_class c on c.oid = p.relid'
            .' join pg_namespace n on n.oid = c.relnamespace'
            .' join pg_stat_activity a on a.pid = p.pid'
            .' where a.query like \'autovacuum:%to prevent wraparound%\''
            // The view lists the vacuums of every database, and a relid is only a table of this one
            // when the vacuum runs here: a database copied from a template carries the same oids.
            .' and p.datid = (select d.oid from pg_catalog.pg_database d where d.datname = pg_catalog.current_database())',
        ));

        $byRelation = [];

        foreach ($rows as $row) {
            $relation = $this->text((object) $row, 'relation');

            if ($relation !== '') {
                $byRelation[$relation] = (object) $row;
            }
        }

        return $byRelation;
    }

    /**
     * The finding for one table, or null when neither clock is close enough to matter.
     *
     * @param  array<string, object>  $running
     * @param  list<string>  $cascaded  the tables the run locks through the `CASCADE` of a `TRUNCATE`
     */
    private function findingFor(PreflightContext $context, object $row, array $running, array $cascaded, bool $rewrites): ?Finding
    {
        $relation = $this->text($row, 'relation');
        $xidAge = $this->number($row, 'xid_age') ?? 0;
        $mxidAge = $this->number($row, 'mxid_age') ?? 0;
        $xidThreshold = $this->number($row, 'xid_threshold') ?? 0;
        $mxidThreshold = $this->number($row, 'mxid_threshold') ?? 0;

        $xidRatio = $xidThreshold > 0 ? $xidAge / $xidThreshold : 0.0;
        $mxidRatio = $mxidThreshold > 0 ? $mxidAge / $mxidThreshold : 0.0;

        // Whichever clock is closer decides, because either one alone starts the worker.
        $onMultixact = $mxidRatio > $xidRatio;
        $ratio = max($xidRatio, $mxidRatio);
        $vacuum = $running[$relation] ?? null;

        if ($ratio < self::NEAR_THRESHOLD && $vacuum === null) {
            return null;
        }

        return Finding::fail(
            ruleId: self::ID,
            messagePrefix: DeployNotice::MESSAGE_PREFIX,
            message: $this->message($this->subject($row, $cascaded), $onMultixact, $xidAge, $mxidAge, $xidThreshold, $mxidThreshold, $ratio, $vacuum, $rewrites),
            location: Location::inCatalog($context->driver, $context->connection, $relation, SchemaObjectType::Table),
            category: Category::Safety,
            level: Level::Capturable,
            stability: StabilityTier::Stable,
            documentationUrl: RuleDocumentationUrl::for(self::ID),
            context: new SubjectContext(driver: $context->driver, profile: $context->profile, strictTools: false),
            severity: $vacuum !== null || $ratio >= self::AT_THRESHOLD ? Severity::High : Severity::Medium,
        )->withDowntimeClass(
            // `blocking`, and it is the accurate word rather than the alarming one: the statement
            // this deploy runs will WAIT, holding its own lock request in the queue, and every
            // reader that arrives behind it waits too.
            DowntimeClass::Blocking,
        );
    }

    /**
     * Which table the deploy locks, and how the lock gets to the one the clocks belong to. A partition is
     * reached through the partitioned table the run locks, and a table the migration does not name through the
     * `CASCADE` of a `TRUNCATE`.
     *
     * @param  list<string>  $cascaded
     */
    private function subject(object $row, array $cascaded): string
    {
        $relation = $this->text($row, 'relation');
        $lockedTable = $this->text($row, 'locked_table');

        if ($lockedTable === '') {
            $lockedTable = $relation;
        }

        $through = in_array($lockedTable, $cascaded, true) ? ' through the CASCADE of a TRUNCATE' : '';

        return $lockedTable === $relation
            ? sprintf(
                'The deploy locks `%s`%s in a mode that the SHARE UPDATE EXCLUSIVE of a vacuum conflicts '
                .'with, and that table is near its freeze horizon.',
                $relation,
                $through,
            )
            : sprintf(
                'The deploy locks `%s`%s, and with it its partition `%s`, in a mode that the SHARE UPDATE '
                .'EXCLUSIVE of a vacuum conflicts with, and that partition is near its freeze horizon.',
                $lockedTable,
                $through,
                $relation,
            );
    }

    /** The sentence a reader acts on — what is close, on which clock, and what to do about it. */
    private function message(
        string $subject,
        bool $onMultixact,
        int $xidAge,
        int $mxidAge,
        int $xidThreshold,
        int $mxidThreshold,
        float $ratio,
        ?object $vacuum,
        bool $rewrites,
    ): string {
        $clock = $onMultixact
            ? sprintf(
                'Its MULTIXACT age is %s against a threshold of %s. Multixacts are consumed by '
                .'LOCKING rather than by writing — one is created as soon as a second transaction '
                .'locks a row somebody else already holds, which is the ordinary state of a '
                .'foreign-key check and of every explicit row lock taken in a SELECT. This is the '
                .'clock that runs '
                .'out on a table whose transaction age looks fine.',
                number_format($mxidAge),
                number_format($mxidThreshold),
            )
            : sprintf(
                'Its transaction age is %s against a threshold of %s.',
                number_format($xidAge),
                number_format($xidThreshold),
            );

        $state = $this->state($ratio, $vacuum);
        $rewriteNote = $rewrites ? $this->rewriteNote() : '';

        return sprintf(
            '%s %s %s An ordinary autovacuum yields '
            .'to a conflicting lock request; one running to prevent wraparound does NOT — it holds '
            .'its lock to the end, and the statement waits behind it, looking from the outside like '
            .'a lock nobody holds.%s The threshold is the lower of the table\'s own setting and the '
            .'cluster\'s, the one autovacuum goes by.',
            $subject,
            $clock,
            $state,
            $rewriteNote,
        );
    }

    /** Where this table stands right now — a worker on it, at the line, or close to it. */
    private function state(float $ratio, ?object $vacuum): string
    {
        if ($vacuum !== null) {
            return sprintf(
                'An anti-wraparound autovacuum is running on it RIGHT NOW (%s%s). Do not cancel it: '
                .'the launcher starts it again within autovacuum_naptime, the work already done is '
                .'thrown away, and the horizon is closer than before. Wait for it, or move the '
                .'deploy.',
                $this->phaseOf($vacuum),
                $this->progress($vacuum),
            );
        }

        if ($ratio >= self::AT_THRESHOLD) {
            return 'It is AT or past the threshold, so the launcher will start an anti-wraparound '
                .'autovacuum on it — possibly while this deploy is running.';
        }

        return 'It is close enough that an anti-wraparound autovacuum can start during this deploy '
            .'window.';
    }

    /** The worker's phase, or the honest absence of one — the view does not always carry it. */
    private function phaseOf(object $vacuum): string
    {
        $phase = $this->text($vacuum, 'phase');

        return $phase === '' ? 'phase not reported' : 'phase '.$phase;
    }

    /** Why a rewrite lengthens the window rather than shortening it. */
    private function rewriteNote(): string
    {
        return ' This run rewrites a table, which makes the window LONGER rather than shorter: the '
            .'lock is held for the whole rewrite, and a vacuum that arrives during it waits, and so '
            .'does everything behind the vacuum.';
    }

    /** How far the running vacuum has got, when the view says. */
    private function progress(object $vacuum): string
    {
        $scanned = $this->number($vacuum, 'heap_blks_scanned');
        $total = $this->number($vacuum, 'heap_blks_total');

        if ($scanned === null || $total === null || $total <= 0) {
            return '';
        }

        return sprintf(', %s of %s blocks scanned', number_format($scanned), number_format($total));
    }

    /**
     * The tables this run's statements lock in a mode a vacuum's SHARE UPDATE EXCLUSIVE conflicts with.
     *
     * Read from the statements' own `targets`, which the capture already resolved — parsing the SQL
     * here would be a second classification free to disagree with the one the report is built on.
     *
     * @return list<string>
     */
    private function lockedTables(PreflightContext $context): array
    {
        $targets = [];

        foreach ($context->pending->statements as $statement) {
            $named = TriggerPolicyOrRule::read($statement->statementKind, $statement->judgedSql() ?? '');

            if ($named instanceof TriggerPolicyOrRule) {
                $targets[] = $named->catalogName();

                continue;
            }

            if (! in_array($statement->statementKind, self::CONFLICTING_KINDS, true)) {
                continue;
            }

            foreach ($statement->targets ?? [] as $target) {
                // A materialized view is examined like a table: it is vacuumed, and the age query
                // reads its freeze clocks.
                if (! in_array($target->type, [SchemaObjectType::Table, SchemaObjectType::MaterializedView], true) || ! $target->isSubject()) {
                    continue;
                }

                // The name as the catalog holds it, schema-qualified or bare. The age query matches
                // a bare name only against the table an unqualified reference finds, so it cannot
                // pick up a table of the same name in another schema. Not the canonical form: that
                // quotes `"Orders"`, and `relname` holds `Orders`, so the table went unexamined.
                $targets[] = $target->catalogName(new PgsqlCanonicalization);
            }
        }

        return array_values(array_unique($targets));
    }

    /**
     * The indexes this run drops or rebuilds by name, concurrently or not: a `DROP INDEX` and a
     * `REINDEX INDEX` name only the index, and both forms of each lock the index's table in a mode a
     * vacuum's SHARE UPDATE EXCLUSIVE conflicts with.
     *
     * @return list<string>
     */
    private function indexesNamedAlone(PreflightContext $context): array
    {
        $indexes = [];

        foreach ($context->pending->statements as $statement) {
            if (! in_array($statement->statementKind, [StatementKind::DropIndex, StatementKind::Reindex], true)) {
                continue;
            }

            foreach ($statement->targets ?? [] as $target) {
                if ($target->type === SchemaObjectType::Index) {
                    $indexes[] = $target->catalogName(new PgsqlCanonicalization);
                }
            }
        }

        return array_values(array_unique($indexes));
    }

    /**
     * Whether anything in this run rewrites a table, which lengthens the window rather than shortening it.
     *
     * Decided as PG.L2.TYPE_CHANGE_REWRITE decides it, from each pending statement's text: a `USING`
     * clause rewrites, and so does a target the type matrix calls a rewrite, unless the statement
     * restates the column's type the way Laravel's `->change()` does, where the current type decides.
     * The statement's kind cannot answer it: PostgreSQL classifies every `ALTER COLUMN` as a plain
     * `alter_table`, and a retyping behind another action carries that action's kind. The kind does
     * answer it for a `VACUUM FULL` or a `CLUSTER`, which rewrite the whole table by definition.
     */
    private function rewritesAnything(PreflightContext $context): bool
    {
        $matrix = PgTypeChangeMatrix::bundled();

        return array_any(
            $context->pending->statements,
            static function (CapturedStatement $statement) use ($matrix): bool {
                if ($statement->statementKind === StatementKind::RebuildTable) {
                    return true;
                }

                $change = ColumnTypeChange::inCanonical($statement->judgedSql() ?? '');

                return $change instanceof ColumnTypeChange && ($change->hasUsingClause()
                    || ($matrix->classify($change->targetType()) === TypeChangeImpact::Rewrite && ! $change->restatesTheColumn()));
            },
        );
    }

    private function text(object $row, string $key): string
    {
        $value = $row->{$key} ?? null;

        return is_scalar($value) ? (string) $value : '';
    }

    private function number(object $row, string $key): ?int
    {
        $value = $row->{$key} ?? null;

        return is_numeric($value) ? (int) $value : null;
    }
}
