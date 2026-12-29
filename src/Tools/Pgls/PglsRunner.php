<?php

declare(strict_types=1);

namespace Pushery\SQLens\Tools\Pgls;

use JsonException;
use Pushery\SQLens\Catalog\SessionBudget;
use Pushery\SQLens\Tools\ProcessRunner;
use Pushery\SQLens\Tools\ToolRunOutcome;
use Pushery\SQLens\Tools\ToolRunResult;

/**
 * Runs the Postgres Language Server's `dblint` against a database and reads its report.
 *
 * Nothing here throws. An amplifier that is asked a question must never be able to end the run
 * that asked it, so every way this can go wrong ends as a named reason.
 *
 * ## What it does to the database, measured
 *
 * This is the one adapter in the package whose tool opens connections of its own, so the question
 * "does it harm anything" could not be reasoned about — it was measured, by recording every message
 * the tool sends to the server. Against 0.25.7 a run issues **sixteen statements, none of them
 * mutating**, over **ten sessions that are all open at once**: twelve reads spread across the
 * sessions, and on one of them a transaction of four statements — `begin`,
 * `set local search_path = ''`, the lint query, `commit`. 0.27.1 and 0.28.2 send eighteen over the
 * same ten sessions, with the same transaction: the two more are reads of `pg_cast` and
 * `pg_operator` for the tool's schema cache, and none of the eighteen mutates.
 *
 * The reads are not free of locks. Two of them call `pg_total_relation_size()` over every relation
 * in the database, which opens each one with ACCESS SHARE for the length of the call. Measured with a
 * migration holding ACCESS EXCLUSIVE on one table: the run waited out its whole timeout, and the
 * killed tool's sessions went on waiting in the lock queue, because the server does not notice a dead
 * client while a backend waits for a lock. So the tool's sessions get the bounds SQLens gives its
 * own, through `PGOPTIONS`, which the tool honors on every one of its ten sessions: see
 * {@see sessionOptions()}.
 *
 * The session count is the other part to plan for. On a server close to `max_connections` a run
 * takes ten slots at once, and the tool has no setting that lowers the number, so this adapter cannot
 * lower it either.
 *
 * That measurement is what makes this adapter defensible under "primum non nocere", and it is a
 * property of somebody else's binary rather than of this code — which is why the real-binary lane
 * re-measures the two properties harm turns on rather than trusting this paragraph: that a run
 * completes as a role with no write privilege, and that it gives up within its lock bound. The
 * statement and session counts are a reading of 0.25.7 and are not re-measured there.
 *
 * ## Why it hands the tool a configuration file
 *
 * Not for safety. Measured: a default `dblint` run issues the same sixteen read-only statements,
 * so `typecheck` and `plpgsql_check` add nothing at the database for this subcommand.
 *
 * The reason is suppression. A `postgres-language-server.jsonc` sitting in the working directory
 * is read and does change the result — measured: one finding became zero, with nothing anywhere
 * saying so. Since SQLens maps this tool's output into its own report, such a file would silence a
 * SQLens finding without passing through the baseline or the ignore list, which are the two places
 * a suppression is supposed to be visible.
 *
 * Squawk's answer to the same problem — point the tool at the null device — does not work here:
 * `--config-path` is read as a DIRECTORY when it names one, so `/dev/null` sends the tool looking
 * for `/dev/null/postgres-language-server.jsonc`. It accepts a FILE path under any name, though,
 * so the package ships one. No temporary file, therefore no cleanup path that also has to run when
 * the run fails, and the configuration is versioned alongside the code that depends on it.
 */
final readonly class PglsRunner
{
    /** The subcommand that lints a database schema, as opposed to a directory of SQL files. */
    private const string SUBCOMMAND = 'dblint';

    /** The shipped configuration that neutralizes whatever the project has in its working directory. */
    public const string NEUTRAL_CONFIG_FILE = 'resources/data/pgls-neutral.json';

    /**
     * The exit codes the tool's contract uses: nothing found, and something found.
     *
     * Measured, and the second one is doing more work than it looks: a connection failure also
     * exits 1, with plain text where the report should be. So the exit code alone cannot separate
     * "found problems" from "never got there" — {@see read()} does that on the output instead.
     */
    private const array CONTRACT_EXIT_CODES = [0, 1];

    /** The variable libpq and the tool read server settings for a new session from. */
    public const string OPTIONS_VARIABLE = 'PGOPTIONS';

    /**
     * How often the server checks, while a statement of the tool runs, that the tool is still there.
     *
     * A run that hits its timeout stops the tool, and a statement already on the server does not
     * notice: it runs on until it finishes or next writes to the closed connection. Measured on
     * PostgreSQL 18.0, the statement of a client killed two seconds in was still active three
     * seconds later without the check and gone with it. One second keeps that tail short and costs
     * the server one poll per second of a running statement.
     */
    public const int CLIENT_CONNECTION_CHECK_INTERVAL_MS = 1000;

    public function __construct(private ProcessRunner $runner, private string $packageRoot) {}

    /**
     * Lint one database and read what comes back.
     *
     * @param  string  $binaryPath  the binary the locator resolved and the version gate accepted
     */
    public function run(string $binaryPath, PglsInvocation $invocation): PglsRunResult
    {
        $result = $this->runner->run(
            $binaryPath,
            $this->arguments($invocation->connection),
            $invocation->timeoutSeconds,
            null,
            // The password and the session bounds, and nothing else. Everything the child gets is
            // named here rather than inherited, so the tool cannot pick up a `PGHOST` from
            // whichever shell started the run and audit a different server than the one
            // under audit.
            [...$invocation->connection->environment(), self::OPTIONS_VARIABLE => $this->sessionOptions($invocation)],
        );

        if ($result->outcome !== ToolRunOutcome::Completed) {
            return PglsRunResult::failed(PglsFailureReason::RunFailed, $this->outcomeDetail($result));
        }

        if (! in_array($result->exitCode, self::CONTRACT_EXIT_CODES, true)) {
            return PglsRunResult::failed(
                PglsFailureReason::RunFailed,
                sprintf('postgrestools exited %d, which is not part of its exit-code contract%s', $result->exitCode, $this->stderrSuffix($result)),
            );
        }

        return $this->read($result, $invocation);
    }

    /**
     * The argv, in a fixed order.
     *
     * Fixed because determinism reaches this far down: two runs against the same database must
     * send the same bytes to the same program, so a report can be compared with the one before it.
     *
     * The password is conspicuously absent. It goes in the environment — an argument list is
     * readable by every user on the machine through `ps`, for as long as the process lives.
     *
     * @return list<string>
     */
    private function arguments(PglsConnection $connection): array
    {
        return [
            self::SUBCOMMAND,
            '--config-path='.$this->packageRoot.'/'.self::NEUTRAL_CONFIG_FILE,
            '--host='.$connection->host,
            '--port='.$connection->port,
            '--username='.$connection->username,
            '--database='.$connection->database,
            '--reporter=json',
            // Without this the tool caps the report at twenty and says nothing about the rest, so a
            // schema with twenty-one problems would report twenty and read as complete.
            '--max-diagnostics=none',
        ];
    }

    /**
     * The settings every session of the tool starts with.
     *
     * The bounds SQLens's own reader sessions run under, and three more. The statement bound is the
     * run's own timeout, and the client check ends a statement whose run was stopped within a
     * second ({@see self::CLIENT_CONNECTION_CHECK_INTERVAL_MS}). The sessions are read-only, which
     * the tool never needs to be anything else, and they carry the configured application name with
     * `-pgls` appended: measured without it, the tool's ten sessions showed an empty name in
     * `pg_stat_activity`. A space in the name is escaped, because the server splits this value on
     * whitespace.
     */
    private function sessionOptions(PglsInvocation $invocation): string
    {
        $session = $this->session($invocation);

        return implode(' ', [
            '-c application_name='.str_replace(['\\', ' '], ['\\\\', '\\ '], $session->applicationName).'-pgls',
            '-c default_transaction_read_only=on',
            '-c lock_timeout='.$session->lockTimeoutMs.'ms',
            '-c statement_timeout='.(int) ceil($invocation->timeoutSeconds * 1000).'ms',
            '-c idle_in_transaction_session_timeout='.$session->idleInTransactionTimeoutMs.'ms',
            '-c client_connection_check_interval='.self::CLIENT_CONNECTION_CHECK_INTERVAL_MS.'ms',
        ]);
    }

    private function session(PglsInvocation $invocation): SessionBudget
    {
        return $invocation->session ?? SessionBudget::of(
            SessionBudget::DEFAULT_STATEMENT_TIMEOUT_MS,
            SessionBudget::DEFAULT_LOCK_TIMEOUT_MS,
            SessionBudget::DEFAULT_IDLE_IN_TRANSACTION_TIMEOUT_MS,
            SessionBudget::DEFAULT_APPLICATION_NAME,
        );
    }

    /** Read the report, or say which way it was not one. */
    private function read(ToolRunResult $result, PglsInvocation $invocation): PglsRunResult
    {
        try {
            $decoded = json_decode($result->stdout, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            // Measured: this is how a connection failure ARRIVES. An unreachable host, a missing
            // database and an unknown role all exit 1 and write plain text, even though
            // `--reporter=json` was asked for. So "the output is not JSON" is not evidence of a
            // broken tool here — it is the ordinary shape of the most likely misconfiguration, and
            // reporting it as a defect in the tool would send the reader to the wrong place.
            // The connection's name, not its coordinates. This detail becomes the message of a
            // finding and goes through every reporter, so a host, a port and a database name written
            // here would leave the machine on every unreachable run. `CredentialRedaction` masks
            // `host` and `database`, and the stderr suffix appended one line down is redacted; this
            // sentence must not put the coordinates back in front of that protection.
            //
            // The reader is holding the configuration this name comes from. They find the host
            // under it; the report gains nothing by repeating it.
            //
            // The tool answers the same way when its session gave up waiting for a lock, measured
            // with ACCESS EXCLUSIVE held on one table: the same exit, the same text. So the sentence
            // names both, with the bound that decided the second.
            return PglsRunResult::failed(
                PglsFailureReason::DatabaseUnreachable,
                sprintf(
                    'postgrestools could not report on the connection "%s" and answered outside its JSON format. '
                    .'It answers this way when it cannot connect, and when one of its sessions waited longer '
                    .'than %d ms for a lock another session holds%s',
                    $invocation->connectionName,
                    $this->session($invocation)->lockTimeoutMs,
                    $this->stderrSuffix($result),
                ),
            );
        }

        if (! is_array($decoded) || ! is_array($decoded['diagnostics'] ?? null) || ! array_is_list($decoded['diagnostics'])) {
            return PglsRunResult::failed(
                PglsFailureReason::OutputUnreadable,
                'postgrestools reported valid JSON without the list of diagnostics this adapter reads',
            );
        }

        $findings = [];

        foreach ($decoded['diagnostics'] as $position => $entry) {
            $finding = PglsRawFinding::fromReportEntry($entry);

            if (! $finding instanceof PglsRawFinding) {
                return PglsRunResult::failed(
                    PglsFailureReason::OutputUnreadable,
                    sprintf('diagnostic %d is missing a required field, or carries a severity this adapter has not measured', $position),
                );
            }

            $findings[] = $finding;
        }

        return PglsRunResult::completed($findings);
    }

    private function outcomeDetail(ToolRunResult $result): string
    {
        return match ($result->outcome) {
            ToolRunOutcome::TimedOut => 'postgrestools did not finish inside its timeout, so nothing was measured'.$this->stderrSuffix($result),
            ToolRunOutcome::Crashed => sprintf('postgrestools was ended by signal %d before it reported anything, so nothing was measured%s', $result->signal, $this->stderrSuffix($result)),
            // The binary was found and the version accepted, so a start failure here means it
            // stopped being runnable between the two.
            default => sprintf('postgrestools could not be started (exit %d)%s', $result->exitCode, $this->stderrSuffix($result)),
        };
    }

    /** The tool's own complaint, when it made one — already bounded and redacted by the runner. */
    private function stderrSuffix(ToolRunResult $result): string
    {
        return $result->stderrExcerpt === '' ? '' : ': '.trim($result->stderrExcerpt);
    }
}
