<?php

declare(strict_types=1);

namespace Pushery\SQLens\Catalog;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Pushery\SQLens\Capture\Shadow\ShadowTargetIdentity;
use Pushery\SQLens\Contracts\SessionDefenses;
use Pushery\SQLens\Drivers\DriverResolutionFailure;
use Pushery\SQLens\Drivers\EffectiveConnectionConfig;
use Pushery\SQLens\Drivers\EngineIdentity;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\ServerVersion as ServerBanner;
use Pushery\SQLens\Subjects\SchemaObjectType;
use Pushery\SQLens\Subjects\SubjectContext;

/**
 * Builds the reader its own named connection, from a copy of the application's config.
 *
 * The copy is the whole idea. Bounding the application's connection would work — and would leave
 * the host application running under SQLens's timeouts and read-only seal long after the audit
 * finished. A tool that changes the behavior of the code it was pointed at has done something worse
 * than the problem it was looking for.
 *
 * A separate name gives a separate PDO handle (verified against the installed framework), so the
 * two sessions cannot reach into each other: the reader's `SET`s are its own, and the application's
 * connection is byte-for-byte what it was before.
 */
final readonly class ReaderConnectionFactory
{
    /** The suffix that makes the reader's connection name recognizable in a stack trace. */
    public const string NAME_SUFFIX = '::sqlens_reader';

    /**
     * The suffix for a reader pointed at a THROWAWAY database rather than the project's.
     *
     * Its own suffix, and that is the load-bearing part. The database manager caches by name, so
     * reusing {@see NAME_SUFFIX} would overwrite the connection the running audit is reading
     * through — silently, because the name would be identical, and the audit would then report on
     * a disposable copy as though it were the project. The same class of mistake the pinned-host
     * purge below already had to be built for.
     */
    public const string SHADOW_NAME_SUFFIX = '::sqlens_shadow_reader';

    /**
     * @param  SessionDefenses|null  $defenses  supplied by the container wherever the factory is
     *                                          resolved. Null only where a test builds the factory by
     *                                          hand, and the reader's copy then carries exactly the
     *                                          application's own options.
     */
    public function __construct(
        private DatabaseManager $database,
        private Repository $config,
        private ?SessionDefenses $defenses = null,
    ) {}

    /**
     * The SOURCE connection a reader connection was derived from — the name a user configured, and
     * the one a finding has to quote.
     *
     * A catalog finding is about one instance, and "a foreign key is unindexed" is unactionable on
     * a project with more than one database without saying which. The reader connection carries a
     * suffixed name of this factory's own making, so recovering the source belongs here, where both
     * halves of that name are defined, rather than in each caller that would have to know the
     * suffix. A connection this factory never made is returned unchanged, which is also correct:
     * that is its name.
     */
    public static function sourceOf(Connection $connection): string
    {
        $name = (string) $connection->getName();

        return str_ends_with($name, self::NAME_SUFFIX)
            ? substr($name, 0, -strlen(self::NAME_SUFFIX))
            : $name;
    }

    /**
     * A sealed reader connection pointed at a shadow database, through the connection that made it.
     *
     * `$source` is the connection the shadow was provisioned and migrated through, the one its
     * session names. Its host, port and credentials are kept and only `database` is set, because
     * that connection is where the shadow exists and an account that may read it. The application's
     * connection is not: with a shadow connection of its own configured, the shadow lives on another
     * server or belongs to another account. That is the whole difference from {@see forConnection()},
     * and it is why this cannot be a flag on that one: the two differ in what they may overwrite, not
     * merely in what they set.
     *
     * On a read/write split it reads the write side, as {@see forPrimary()} does, and here that is
     * the only server that has the database at all: provisioning created it and ran the migrations
     * through the source connection, and the framework sends DDL to the write side. The connection's
     * base keys alone name no such server, or name `127.0.0.1` where the configuration left Laravel's
     * default in place.
     *
     * The connection is rebuilt on every call rather than cached, because the shadow database name
     * is different every run — a cached entry under this name would point at a database that has
     * already been dropped, and the failure would arrive as a connection error naming a database
     * nobody recognizes.
     *
     * @throws UnknownReaderConnection when the source connection is not configured
     * @throws AmbiguousPrimaryHost when the write side leaves several servers open and `sqlens.host` names none of them
     */
    public function forShadowDatabase(string $source, string $database): Connection
    {
        $name = $source.self::SHADOW_NAME_SUFFIX;
        $settings = $this->config->get('database.connections.'.$source);

        if (! is_array($settings)) {
            throw new UnknownReaderConnection($source);
        }

        // `primaryOf()` resolves the URL before the swap below: the framework lays a `url`'s
        // components over the keys, `database` among them, so a swap on the raw keys would name a
        // database this reader never reaches, and the expected schema would be read from the one the
        // URL names.
        $settings = $this->openedForReading($this->primaryOf($source, $settings));
        $settings['database'] = $database;

        // Purged before it is set, not after: the manager holds a live handle under this name from
        // the previous run, and `config()->set()` alone does not reach an already-resolved
        // connection. Without the purge the second shadow read of a process silently answers from
        // the first shadow's database.
        $this->database->purge($name);
        $this->config->set('database.connections.'.$name, $settings);

        return $this->database->connection($name);
    }

    /**
     * The reader connection for an application connection name.
     *
     * Idempotent: asking twice for the same source returns the same connection, because the
     * database manager caches by name — so a run does not accumulate sessions on the server it is
     * trying not to burden.
     *
     * @param  string|null  $pinnedHost  the one host this run addresses, when the configuration
     *                                   offered a choice. Written onto the reader's own copy of the
     *                                   config, never onto the application's.
     */
    public function forConnection(string $source, ?string $pinnedHost = null): Connection
    {
        $name = $source.self::NAME_SUFFIX;
        $existing = $this->config->get('database.connections.'.$name);

        // A cached connection whose host is not the one this run pinned is the wrong server, and
        // reusing it would answer a question about a database nobody asked about, with nothing to show it, because
        // the name is identical. Rebuilt instead: the name is part of the contract
        // ({@see self::sourceOf()}) and so cannot carry the host, which leaves purging as the only
        // way for a second pin in one process to actually take effect.
        if (is_array($existing) && ($existing['host'] ?? null) !== $pinnedHost && $pinnedHost !== null) {
            $this->database->purge($name);
            $existing = null;
        }

        if ($existing === null) {
            $settings = $this->config->get('database.connections.'.$source);

            if (! is_array($settings)) {
                throw new UnknownReaderConnection($source);
            }

            // The URL resolved, the read/write split dropped and the pinned host set, in one place
            // shared with every tool that has to reach the same database. The reasons for each step
            // are on EffectiveConnectionConfig::forReading().
            $settings = $this->openedForReading(EffectiveConnectionConfig::forReading($settings, $pinnedHost));

            $this->config->set('database.connections.'.$name, $settings);
        }

        return $this->database->connection($name);
    }

    /**
     * The reader connection for the server the migrations reach: the write side of a read/write
     * split, and the connection itself otherwise.
     *
     * {@see forConnection()} reads for an audit, which reads the read side and takes the host its
     * instance resolution pinned. The deploy commands ask about the server a migration waits on,
     * builds on and leaves behind, and that is where `migrate` runs. Dropping the split, as the audit
     * reader does without a pin, leaves the connection's base keys: on a connection configured the
     * way Laravel's documentation shows, `127.0.0.1` or no host at all, a server nobody named.
     *
     * `sqlens.host` is consulted only where the write side itself leaves a choice. A host the write
     * side does not offer is the audit's pin on a replica, and a deploy check does not follow it
     * there.
     *
     * The copy is rebuilt whenever the cached one differs from it. The name is shared with the
     * audit's reader, because {@see self::sourceOf()} reads the source back out of it, so within one
     * process a copy the audit built for a replica would otherwise answer here for the primary.
     *
     * @throws UnknownReaderConnection when the source connection is not configured
     * @throws AmbiguousPrimaryHost when the write side leaves several servers open and `sqlens.host` names none of them
     */
    public function forPrimary(string $source): Connection
    {
        $name = $source.self::NAME_SUFFIX;
        $settings = $this->config->get('database.connections.'.$source);

        if (! is_array($settings)) {
            throw new UnknownReaderConnection($source);
        }

        $settings = $this->openedForReading($this->primaryOf($source, $settings));

        if ($this->config->get('database.connections.'.$name) !== $settings) {
            $this->database->purge($name);
            $this->config->set('database.connections.'.$name, $settings);
        }

        return $this->database->connection($name);
    }

    /**
     * The configuration of the server a connection's migrations reach.
     *
     * @param  array<array-key, mixed>  $settings
     * @return array<array-key, mixed>
     *
     * @throws AmbiguousPrimaryHost when the write side leaves several servers open and `sqlens.host` names none of them
     */
    private function primaryOf(string $source, array $settings): array
    {
        $pinned = $this->configuredHost();
        $primary = PrimaryEndpoint::of($settings, $pinned);

        if ($primary->settings === null) {
            throw new AmbiguousPrimaryHost($source, $primary->hosts, $pinned);
        }

        return $primary->settings;
    }

    /** The host `sqlens.host` pins, or null when it pins none. */
    private function configuredHost(): ?string
    {
        $host = $this->config->get('sqlens.host');

        return is_string($host) && $host !== '' ? $host : null;
    }

    /**
     * The reader's copy with the PDO attributes its driver needs for reading, on top of whatever the
     * application configured.
     *
     * Which attributes, and for which driver, is not decided here: this class names no engine. The
     * answer comes from {@see SessionDefenses::readerConnectionOptions()}, and an engine that needs
     * nothing, or one this build does not recognize, gets its settings back unchanged.
     *
     * Replaced by key rather than merged: the options are keyed by PDO attribute constants, which are
     * integers, and a merge would renumber them into different attributes.
     *
     * The driver is read the way every reader in this package reads it, so a copy of a connection
     * configured by `url` alone gets the attributes its scheme calls for.
     *
     * @param  array<array-key, mixed>  $settings
     * @return array<array-key, mixed>
     */
    private function openedForReading(array $settings): array
    {
        $driver = EffectiveConnectionConfig::driverFor($settings);
        $attributes = is_string($driver) && $this->defenses instanceof SessionDefenses
            ? $this->defenses->readerConnectionOptions($driver)
            : [];

        if ($attributes === []) {
            return $settings;
        }

        $settings['options'] = array_replace(is_array($settings['options'] ?? null) ? $settings['options'] : [], $attributes);

        return $settings;
    }

    /**
     * The SEALED session a preflight reads through, or the reason there is none.
     *
     * It hands back a session rather than a connection, and that is not convenience. The console
     * layer may not name a database class at all — the purity guard says so, and it is right: a
     * command that held a `Connection` is a command one line away from querying through it. Handing
     * it a sealed session gives it everything it needs and nothing it should not have.
     *
     * Answers with a session or a named reason, never an exception: this runs inside a gate, and a
     * gate that dies on its own configuration has blocked a deploy without saying anything about the
     * database.
     *
     * The REAL server version comes back with it, read through the identity reader the rest of the
     * package already uses — never a second way to ask, because the whole point of the check that
     * consumes it is that one of two answers is wrong.
     *
     * It is resolved here rather than handed to the caller as a connection, and the reason is a
     * collision between two of this repo's own rules: the console may name no database class, and
     * Rector rewrites a null check on one into an `instanceof` that names it. Returning the parsed
     * version instead means the console never holds a connection at all, which satisfies both
     * without either being weakened.
     *
     * A version the server would not give comes back null rather than guessed. The check turns that
     * into a named `undetermined`; a plausible number here would make the comparison agree with
     * itself.
     *
     * The READERS come back with it for the same reason, and it is the one that made this a value
     * object rather than a longer list: a check needing statistics or live activity would otherwise
     * have to build its own, which needs the connection the console may not hold.
     */
    public function forPreflight(SessionDefenses $defenses, CatalogReaderFactory $readers, SubjectContext $context, ?string $requested = null): PreflightResolution
    {
        $resolution = PreflightConnection::resolve($this->config);

        if ($resolution->name === null) {
            return PreflightResolution::refused($resolution->skip ?? CatalogSkip::for(
                SchemaObjectType::Database,
                '(none)',
                SkipReason::NotReadable,
                'no preflight connection could be resolved, and this reading will not fall back to '
                .'the connection that runs your migrations.',
            ));
        }

        // The verdict is reported under the connection that was asked about, and the reading goes
        // through the preflight connection. That is right only while both reach the same database:
        // then the preflight connection is a lower-privileged way into the very database the verdict
        // names. When they reach different databases, reading through the asked-about connection
        // instead would spend the migration privileges this reading exists to avoid, so the answer
        // is a refusal naming both.
        if (! in_array($requested, [null, '', $resolution->name], true)
            && ! $this->reachesTheSameDatabase($requested, $resolution->name)) {
            return PreflightResolution::refused(CatalogSkip::for(
                SchemaObjectType::Database,
                $requested,
                SkipReason::NotReadable,
                sprintf(
                    'the connection `%s` and the preflight connection `%s` reach different databases, and '
                    .'this reading goes through `%s`: a verdict reported for `%s` would describe another '
                    .'database. Point `sqlens.preflight.connection` at a read-only connection to the '
                    .'database `%s` reaches, or ask about a connection on the database `%s` reads.',
                    $requested,
                    $resolution->name,
                    $resolution->name,
                    $requested,
                    $requested,
                    $resolution->name,
                ),
            ));
        }

        try {
            // The primary, because every question a preflight asks is about the server the
            // migration will run on: its locks, its activity, its disk.
            $connection = $this->forPrimary($resolution->name);
        } catch (AmbiguousPrimaryHost $ambiguous) {
            return PreflightResolution::refused(CatalogSkip::for(
                SchemaObjectType::Database,
                $resolution->name,
                SkipReason::NotReadable,
                $ambiguous->getMessage(),
            ));
        } catch (UnknownReaderConnection) {
            // Belt and braces with the resolution's own check, and not redundant: the resolution
            // reads the config, this reaches the manager, and a connection can be removed between
            // the two. Either way the answer is a reason rather than a throw.
            return PreflightResolution::refused(CatalogSkip::for(
                SchemaObjectType::Database,
                $resolution->name,
                SkipReason::NotReadable,
                'the preflight connection named in configuration could not be opened, and this '
                .'reading will not fall back to the connection that runs your migrations.',
            ));
        }

        $driver = (string) $connection->getDriverName();

        if (! $readers->supports($driver)) {
            // A driver this build has no readers for is a named refusal, not an exception. The gate
            // runs inside a deploy script, and a throw there stops the deploy with a stack trace
            // instead of a sentence — about a scope decision this package made, not about anything
            // wrong with the database.
            return PreflightResolution::refused(CatalogSkip::for(
                SchemaObjectType::Database,
                $driver,
                SkipReason::UnsupportedDriver,
                sprintf(
                    'the "%s" driver has no catalog readers in this build, so a preflight against it '
                    .'could not read anything — including the server version every later check is '
                    .'measured against. This is a named absence rather than an empty run: a gate '
                    .'that answered clean here would have looked at nothing.',
                    $driver,
                ),
            ), $driver);
        }

        // Built once and reused, deliberately. `CatalogReaderFactory::for()` constructs a fresh set
        // each call, so asking it three times would hand three checks three different reader objects
        // over the same connection — harmless today and exactly the kind of thing that stops being
        // harmless the first time a reader caches anything.
        $built = $readers->for($driver, $connection, $this->budget(), $context);

        $identity = $built->identity->read($resolution->name);

        // The engine that answered, asked of the handshake this reading just opened. MariaDB answers
        // Laravel's `mysql` driver without sharing MySQL 8.4's semantics, so every check a gate runs
        // after this would judge its locks, settings and grants as MySQL's: confident, specific and
        // about another product. Refused here, where predeploy and postdeploy both open their
        // reader, by the same unit that refuses such a server to the lint run. A connection that
        // never opened carries no banner, and the checks report that absence by its own name.
        $banner = ServerBanner::bannerOf($connection);
        $impostor = $banner === null ? null : EngineIdentity::impostor($driver, $banner);

        if ($impostor instanceof DriverResolutionFailure) {
            return PreflightResolution::refused(CatalogSkip::for(
                SchemaObjectType::Database,
                $resolution->name,
                SkipReason::UnsupportedDriver,
                $impostor->detail.', and its locks, settings and grants are not MySQL 8.4\'s. Nothing '
                .'was checked: a gate that judged them as MySQL\'s would answer about the wrong product.',
            ), $driver);
        }

        // An `if` rather than a ternary, and the reason is the coverage report rather than taste:
        // a bare `: null` arm is EXECUTED and still counted uncovered by the driver, so the line
        // shows up as a gap nobody can close by writing a test. Spelling it out makes the
        // measurement match what actually runs.
        $parsed = null;

        if (is_string($identity->serverVersion)) {
            $parsed = ServerVersion::parse($identity->serverVersion, $driver);
        }

        return PreflightResolution::resolved(
            session: $this->sessionFor($connection, $defenses),
            driver: $driver,
            serverVersion: $parsed instanceof ServerVersion ? $parsed : null,
            advisory: $resolution->advisory(),
            // No `readerSkip` alongside them, and that is a MEASURED correction rather than an
            // omission. The first version carried one, on the assumption that a supported driver
            // could still implement only half the reader set. It cannot: `supports()` is asked above
            // and answers from the same builder map `for()` reads, so a driver that gets this far
            // has a builder, and every builder in this package returns a complete set. The coverage
            // gate found the else branch unreachable, which is what that guarantee looks like from
            // the outside.
            //
            // If a partial driver is ever wanted, the honest place to express it is `supports()` —
            // one question with one answer — not a second, quieter check here that would let a
            // half-supported driver through the first gate and stop it at the second.
            statistics: $built->statistics,
            activity: $built->activity,
            migrationRole: $resolution->migrationRole,
            identity: $identity,
        );
    }

    /**
     * Seal a connection read-only, using a defense chosen by something that knows the engines.
     *
     * The construction lives here and the CHOICE arrives as an argument, and both halves matter.
     * This namespace may hold a database class; the console layer may not, so a command that built
     * the session itself would have to name one. And this namespace may not know an engine, so the
     * defense cannot be picked here either. Splitting it that way is what lets both rules hold.
     */
    public function sessionFor(Connection $connection, SessionDefenses $defenses): ReaderSession
    {
        return new ReaderSession($connection, $defenses->for((string) $connection->getDriverName()), $this->budget());
    }

    /** The configured budget, refusing the values that would remove the bound. */
    public function budget(): SessionBudget
    {
        return SessionBudget::of(
            $this->intSetting('statement_timeout', SessionBudget::DEFAULT_STATEMENT_TIMEOUT_MS),
            $this->intSetting('lock_timeout', SessionBudget::DEFAULT_LOCK_TIMEOUT_MS),
            $this->intSetting('idle_in_transaction_timeout', SessionBudget::DEFAULT_IDLE_IN_TRANSACTION_TIMEOUT_MS),
            $this->stringSetting('application_name', SessionBudget::DEFAULT_APPLICATION_NAME),
            $this->readBudgetMs(),
        );
    }

    /** The whole-reading budget, or the documented default when a project has not stated one. */
    private function readBudgetMs(): int
    {
        $value = $this->config->get('sqlens.catalog.budget_ms');

        return is_int($value) ? $value : SessionBudget::DEFAULT_READ_BUDGET_MS;
    }

    /**
     * Absent and wrong are different, and treating them alike would crash a run.
     *
     * The budget refuses a 0 by name, so returning 0 for an absent key would end a run whose
     * config does not mention `statement_timeout` with an uncaught `InvalidSessionBudget`
     * — a stack trace instead of the misconfiguration exit code, naming a value the user never
     * wrote: "0 would mean wait forever".
     *
     * Two ordinary situations produce an absent key, and neither is a mistake:
     *
     *   * a config published by an earlier version, which froze before this key existed. Every
     *     consuming app that ran `vendor:publish` has one, and it never gains a key again.
     *   * a config written with only the keys the project cares about, which is what the
     *     documentation recommends over copying the whole file.
     *
     * So absence takes the shipped default — exactly the treatment `readBudgetMs()` below gives
     * its own key.
     *
     * A value that is present and is not an integer reaches the budget as a zero, and the budget
     * refuses it, naming the key: reading a typo as "no limit" would silently unbound a reader
     * pointed at production.
     */
    private function intSetting(string $key, int $default): int
    {
        $value = $this->config->get('sqlens.catalog.session.'.$key);

        if ($value === null) {
            return $default;
        }

        return is_int($value) ? $value : 0;
    }

    /** Absent takes the shipped name; present-but-not-a-string stays a refusal. See intSetting(). */
    private function stringSetting(string $key, string $default): string
    {
        $value = $this->config->get('sqlens.catalog.session.'.$key);

        if ($value === null) {
            return $default;
        }

        return is_string($value) ? $value : '';
    }

    /**
     * Whether two configured connections reach the same database on the same server.
     *
     * Compared as the framework resolves them, so a `url` counts, and through the one identity the
     * shadow locks already use, so `localhost` and `127.0.0.1` or an omitted default port do not
     * read as two places. The credentials are not part of it: a read-only role and the migration
     * role on one database are the case this exists to allow. A connection that is not configured
     * reaches nothing, and nothing is not the same database as anything.
     */
    private function reachesTheSameDatabase(string $one, string $other): bool
    {
        $first = EffectiveConnectionConfig::for($this->config->get('database.connections.'.$one));

        return $first !== []
            && ShadowTargetIdentity::identity($first) === ShadowTargetIdentity::identity(
                EffectiveConnectionConfig::for($this->config->get('database.connections.'.$other)),
            );
    }
}
