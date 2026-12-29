<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Deploy;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Contracts\PostdeployCheck;
use Pushery\SQLens\Contracts\PreflightCheck;
use Pushery\SQLens\Deploy\CheckResult;
use Pushery\SQLens\Deploy\Contracts\ProducesDebt;
use Pushery\SQLens\Deploy\PendingWork;
use Pushery\SQLens\Deploy\PostdeployContext;
use Pushery\SQLens\Deploy\PreflightContext;
use Pushery\SQLens\Findings\CompositeCredentialRedactor;
use Pushery\SQLens\Findings\DowntimeClass;
use Pushery\SQLens\Findings\Finding;
use Pushery\SQLens\Findings\Outcome;
use Pushery\SQLens\Findings\UndeterminedReason;
use Throwable;

/**
 * The same INVALID-index reading, taken after the deploy instead of before it.
 *
 * ## It adapts rather than reimplements, and that is the point
 *
 * {@see InvalidIndexCheck} owns the catalog query, the `pg_depend` exclusion, the partition dedupe
 * and the finding identity. This class calls it. A second implementation over the same catalog state
 * would let one command report what the other did not — the same database answering differently
 * depending on which command asked, which is the determinism break this package treats as a defect
 * rather than an inconsistency.
 *
 * The finding IDs are therefore identical across `sqlens:predeploy` and `sqlens:postdeploy` by
 * construction, and a test compares two real runs against a server to keep it that way.
 *
 * ## The one intervention: a build that is still running
 *
 * `indisvalid = false` is LEGITIMATE while a `CREATE INDEX CONCURRENTLY` is in flight — and
 * immediately after `migrate --force` that is the realistic case, not the exotic one. A deploy that
 * kicked off a concurrent build would otherwise be told, seconds later, to drop it.
 *
 * So when the inner check reports something, the invalid indexes are read once more, this time with
 * `pg_stat_progress_create_index`, and each finding is judged on its own:
 *
 * - no build on its table: the finding stands as it is;
 * - a build on its table: `undetermined`, {@see UndeterminedReason::IndexBuildInProgress};
 * - a build in this database whose table this role may not see: `undetermined`,
 *   {@see UndeterminedReason::InvalidIndexFoundButBuildsUnverifiable}.
 *
 * The match is by table, because a running `REINDEX CONCURRENTLY` reports the index it replaces and
 * not the transient one that is invalid meanwhile. A real leftover on a table that is being built on
 * is therefore held too, until the build has finished. A table and its TOAST table count as one, on
 * both sides of the match: `REINDEX TABLE CONCURRENTLY` rebuilds the indexes of both in one run, and
 * the view names one of the two tables at a time.
 *
 * A held finding stays in the report, with its rule, its place and both of its axes, and without the
 * advice to drop the index: following it would remove the index somebody is building.
 *
 * ## Why holding a finding cannot become a pass
 *
 * A held finding is `undetermined` with its reason named, and so is every finding when the second
 * reading fails. Only an index that reading no longer lists as invalid is left out: it was finished
 * or dropped between the two.
 */
final readonly class PostdeployInvalidIndexCheck implements PostdeployCheck, ProducesDebt
{
    /**
     * An INVALID index is a debt: it sits there until somebody drops it, and nothing about the
     * passage of time makes it go away.
     *
     * The half of this question worth building. The other half — a STATIC rule
     * reporting `CREATE INDEX CONCURRENTLY` in a migration as debt — would contradict the package's
     * own advice: `PG.L2.INDEX_NOT_CONCURRENT` calls `CONCURRENTLY` "the safe form" and asks for it
     * by name. A rule flagging the recommended shape is a false-positive machine that also argues
     * with its neighbor.
     *
     * What is real is the wreckage: an index left `indisvalid = false` by a run that did not finish.
     * That is a fact in `pg_index`, it blocks the next `CREATE INDEX` of the same name, and until
     * now it was reported on every run with no date and no way to say "known, next window".
     */
    public function debtKind(): string
    {
        return InvalidIndexCheck::DEBT_KIND;
    }

    /**
     * The index this finding leaves behind, read from the finding's own object identity.
     *
     * Only the plain finding reaches here at all: the registrar matches a finding to its claimant by
     * ID, and this class answers for `DEPLOY.LEGACY.INVALID_INDEX`. The name-collision finding
     * carries a different id and is therefore never claimed — which is the right answer rather than
     * an accident. That one reports a deploy that will stop at a named statement; making it
     * acknowledgeable would let a team silence a blocker instead of clearing it.
     */
    public function debtReference(Finding $finding): ?string
    {
        return $finding->location->objectName;
    }

    /**
     * @param  PreflightCheck  $inner  the CONTRACT, not the class: {@see InvalidIndexCheck} is
     *                                 `final readonly` and cannot be doubled, and the attempt fails
     *                                 as a COMPILE error — an empty log, exit 1, zero reported
     *                                 failures. The default is still the real check, so nothing at
     *                                 a call site changes.
     */
    public function __construct(private PreflightCheck $inner = new InvalidIndexCheck) {}

    public function id(): string
    {
        return InvalidIndexCheck::ID;
    }

    public function appliesTo(string $driver): bool
    {
        return $this->inner->appliesTo($driver);
    }

    public function run(PostdeployContext $context): CheckResult
    {
        $result = $this->inner->run($this->asPreflight($context));

        if ($result->outcome !== Outcome::Fail) {
            // A pass stays a pass and an `undetermined` keeps the reason the inner check gave it.
            // Only a FINDING can be wrong for the post-deploy moment, so only a finding is examined.
            return $result;
        }

        try {
            $indexes = $this->invalidIndexes($context);
        } catch (Throwable $failure) {
            // Both halves over the server's words alone, never over the sentences built around them,
            // so an index whose name equals a configured value keeps its name.
            return $this->unreadable($result->findings, new CompositeCredentialRedactor()->redact($failure->getMessage()));
        }

        $failed = [];
        $held = [];
        $first = null;
        $building = [];
        $hidden = [];

        foreach ($result->findings as $finding) {
            $index = $indexes[(string) $finding->location->objectName] ?? null;

            // The index became valid or was dropped between the two readings.
            if ($index === null) {
                continue;
            }

            if ($index['build'] === 'none') {
                $failed[] = $finding;

                continue;
            }

            if ($index['build'] === 'running') {
                $why = UndeterminedReason::IndexBuildInProgress;
                $building[] = $index['on'];
                $message = 'The index `%s` on `%s` is INVALID, and an index build is running on that table. A build '
                    .'leaves its index invalid until it has finished, so this may be the one still being built. '
                    .'Check again once the build has finished.';
            } else {
                $why = UndeterminedReason::InvalidIndexFoundButBuildsUnverifiable;
                $hidden[] = $index['on'];
                $message = 'The index `%s` on `%s` is INVALID, and an index build in this database hides its table '
                    .'from this role, so it may be building this one. A role with `pg_read_all_stats` sees which '
                    .'table a build is on. Check again once the build has finished.';
            }

            $first ??= $why;
            $held[] = $this->held($finding, $why, sprintf($message, $index['name'], $index['table']));
        }

        if ($failed !== []) {
            return CheckResult::fail($this->id(), [...$failed, ...$held]);
        }

        // Nothing failed and nothing is held: every index was finished or dropped meanwhile.
        if ($first === null) {
            return CheckResult::pass($this->id());
        }

        $why = [];

        if ($building !== []) {
            $why[] = 'an index build is running on '.implode(', ', array_unique($building))
                .', and a build leaves its index invalid until it has finished';
        }

        if ($hidden !== []) {
            $why[] = 'an index build in this database hides its table from this role, so none on '
                .implode(', ', array_unique($hidden)).' could be ruled out';
        }

        return CheckResult::undetermined(
            $this->id(),
            $first,
            sprintf(
                '%d index(es) report `indisvalid = false` and are held rather than reported as leftovers: %s. '
                .'Check again once the build has finished.',
                count($held),
                implode('; ', $why),
            ),
            $held,
        );
    }

    /**
     * Every index the catalog marks invalid, under the name the inner check writes into a location,
     * with its table and with whether a build is running on that table.
     *
     * The build state is decided as the catalog reader decides it: only builds of this database,
     * matched by table, a TOAST table counting as the table it belongs to. Without
     * `pg_read_all_stats` the view still lists another role's build, with its relation hidden, and
     * such a build reads as `unverifiable` rather than as none.
     *
     * The catalog reader reads no index in `pg_toast`, so only its builds need the TOAST table
     * resolved. This reading lists those indexes too and resolves both sides.
     *
     * @return array<string, array{name: string, table: string, on: string, build: string}>
     */
    #[RawSql(reason: 'reads pg_index.indisvalid together with pg_stat_progress_create_index; whether a build is running on a table is a server fact with no model equivalent')]
    private function invalidIndexes(PostdeployContext $context): array
    {
        $rows = $context->session->read(static fn (Connection $db): array => $db->select(<<<'SQL'
            WITH builds AS MATERIALIZED (
                -- A build on a TOAST table counts for the table it belongs to. A hidden relation
                -- joins nothing and stays NULL.
                SELECT COALESCE(owning.oid, p.relid) AS relid
                  FROM pg_catalog.pg_stat_progress_create_index p
                  LEFT JOIN pg_catalog.pg_class owning ON owning.reltoastrelid = p.relid
                 WHERE p.datid = (SELECT d.oid FROM pg_catalog.pg_database d
                                   WHERE d.datname = pg_catalog.current_database())
            )
            SELECT n.nspname AS schema_name,
                   c.relname AS index_name,
                   t.relname AS table_name,
                   CASE
                       WHEN EXISTS (SELECT 1 FROM builds b
                                     WHERE b.relid = COALESCE(parent.oid, i.indrelid)) THEN 'running'
                       WHEN EXISTS (SELECT 1 FROM builds b WHERE b.relid IS NULL) THEN 'unverifiable'
                       ELSE 'none'
                   END AS build_state
              FROM pg_catalog.pg_index i
              JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
              JOIN pg_catalog.pg_class t ON t.oid = i.indrelid
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              -- For an index on a TOAST table: the table that TOAST table belongs to.
              LEFT JOIN pg_catalog.pg_class parent ON parent.reltoastrelid = i.indrelid
             WHERE i.indisvalid = false
             ORDER BY n.nspname, t.relname, c.relname
            SQL));

        $indexes = [];

        foreach ($rows as $raw) {
            $row = (object) $raw;
            $schema = $this->text($row, 'schema_name');
            $name = $this->text($row, 'index_name');
            $table = $this->text($row, 'table_name');

            $indexes[$schema === '' ? $name : $schema.'.'.$name] = [
                'name' => $name,
                'table' => $table,
                'on' => $schema === '' ? $table : $schema.'.'.$table,
                'build' => $this->text($row, 'build_state'),
            ];
        }

        return $indexes;
    }

    /**
     * Every finding held, because the second reading failed and no build could be ruled out.
     *
     * The server's words travel in each finding as well as in the reason: a report built from the
     * findings carries no other sentence, and they are what says which privilege is missing. They
     * arrive with the configured values and the coordinates already taken out.
     *
     * @param  list<Finding>  $findings
     */
    private function unreadable(array $findings, string $serverSaid): CheckResult
    {
        $held = array_map(
            fn (Finding $finding): Finding => $this->held($finding, UndeterminedReason::ActivityUnreadable, sprintf(
                'The index `%s` is INVALID, and the running index builds could not be read, so one still making '
                .'it could not be ruled out: %s',
                (string) $finding->location->objectName,
                $serverSaid,
            )),
            $findings,
        );

        return CheckResult::undetermined(
            $this->id(),
            UndeterminedReason::ActivityUnreadable,
            sprintf(
                '%d index(es) report `indisvalid = false`, and the running index builds could not be read, so a '
                .'build still in flight could not be ruled out: %s',
                count($findings),
                $serverSaid,
            ),
            $held,
        );
    }

    /**
     * The inner finding, held: the same rule, place and axes, an outcome that says the question is
     * open, and a message of its own, so the advice to drop the index does not travel with it.
     */
    private function held(Finding $finding, UndeterminedReason $why, string $message): Finding
    {
        $held = Finding::undetermined(
            ruleId: $finding->ruleId,
            messagePrefix: $finding->messagePrefix,
            message: $message,
            reason: $why,
            location: $finding->location,
            category: $finding->category,
            level: $finding->level,
            stability: $finding->stability,
            documentationUrl: $finding->documentationUrl,
            context: $finding->context,
            severity: $finding->severity,
        );

        return $finding->downtimeClass instanceof DowntimeClass ? $held->withDowntimeClass($finding->downtimeClass) : $held;
    }

    /** One column as a string; anything that is not a scalar is no name. */
    private function text(object $row, string $column): string
    {
        $value = $row->{$column} ?? null;

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * The inner check's world, built from this one.
     *
     * The pending set is EMPTY here and that is correct rather than convenient: after
     * `migrate --force` nothing is pending, and this check never consults it — it asks the catalog
     * what exists, not what is about to. An adapter may only wrap a check for which both halves of
     * that sentence are true.
     */
    private function asPreflight(PostdeployContext $context): PreflightContext
    {
        return new PreflightContext(
            connection: $context->connection,
            driver: $context->driver,
            serverVersion: $context->serverVersion,
            session: $context->session,
            pending: new PendingWork,
            profile: $context->profile,
            deadlineAt: hrtime(true) + ($context->remainingBudgetMs() * 1_000_000),
            activity: $context->activity,
        );
    }
}
