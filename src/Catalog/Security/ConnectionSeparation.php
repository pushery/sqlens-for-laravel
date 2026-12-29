<?php

declare(strict_types=1);

namespace Pushery\SQLens\Catalog\Security;

/**
 * Which connection the application serves requests with, which one deploys migrations, and which role
 * each of those resolves to.
 *
 * It exists so the least-privilege rules can be judged in a test without a container: the alternative
 * is a rule that reaches into config and a database manager itself, which is a rule nobody can put
 * into a state — and the states that matter here are precisely the awkward ones (nothing configured,
 * both the same, a name that resolves to nothing).
 *
 * Every field may be null, and null means something different in each: an unset connection name is a
 * question the project has not answered, and an unresolved role is a name that answers to nothing. The
 * rules tell those apart, which is why they are separate fields rather than one.
 */
final readonly class ConnectionSeparation
{
    public function __construct(
        /** The configured `security.runtime_connection`, or null when the project has not set it. */
        public ?string $runtime = null,
        /** The configured `security.migration_connection`, or null when the project has not set it. */
        public ?string $migration = null,
        /** The role the runtime connection authenticates as, when it could be resolved. */
        public ?string $runtimeRole = null,
        /**
         * Who the runtime connection actually is — a digest of its user, host and database, or null
         * when the configuration does not say. Compared, never printed.
         *
         * Separate from {@see self::$runtime}, which is only the NAME under which a project filed
         * the connection. Two names are not two identities, and the gap between them is where the
         * measure this type exists to check stops being taken unnoticed.
         */
        public ?string $runtimeIdentity = null,
        /** The same for the migration connection: who it is, not what it is called. */
        public ?string $migrationIdentity = null,
        /**
         * The connection this RUN addressed, or null when it did not name one.
         *
         * The three fields above describe the project's configuration; this one describes the run
         * looking at it. Keeping them apart is the whole point — see {@see self::auditedIsRuntime()}.
         */
        public ?string $audited = null,
        /**
         * Whether the framework migrates the migration connection over its `direct` block.
         *
         * Then one connection name carries two accounts, so a project that runs its requests through
         * a pooler and its migrations as the schema owner names the same connection twice. The names
         * agree, and only the two identities above say whether the accounts do.
         */
        public bool $migrationDirect = false,
    ) {}

    /**
     * Whether this run is looking at the RUNTIME connection — three-valued, and the middle value is
     * the reason this exists.
     *
     * Everything else here is read off the configuration, and `runtimeRole` is filled from whichever
     * account the run authenticated as — unconditionally. So on a run made over the MIGRATION
     * connection, "the runtime role" silently means the migration role.
     *
     * Both kinds of reader fall into that. A rule that judges the CONNECTING role would report the
     * migration role as the runtime one, and a reader comparing a catalog row's GRANTEE against
     * `runtimeRole` finds the rows that account holds: the migration role's own grants, reported as
     * the runtime role's with the advice to revoke what the deploy depends on. So
     * {@see self::isRuntimeGrantee()} answers only on a run over the runtime connection too.
     *
     * `null` means the question is not answerable: the run named no connection, or the project named
     * no runtime one. Answering `false` there would smuggle in a guess, and answering `true` would
     * smuggle in a worse one.
     */
    public function auditedIsRuntime(): ?bool
    {
        if ($this->audited === null || $this->audited === '' || $this->runtime === null || $this->runtime === '') {
            return null;
        }

        return $this->audited === $this->runtime;
    }

    /**
     * Whether a grant's grantee is the runtime role.
     *
     * False when the runtime role is unknown — not "maybe": a rule acting on a maybe would attach a
     * finding to whichever role happened to sort first, and name a fix for somebody else's account.
     * Unknown includes every run that is not looking at the runtime connection, because
     * `runtimeRole` is then the account that run connected as.
     *
     * @param  list<string>  $reachableFromRuntime  roles the runtime role holds the rights of through membership
     */
    public function isRuntimeGrantee(string $grantee, array $reachableFromRuntime = []): bool
    {
        // The runtime CONNECTION has to be declared and has to be the one this run addressed, not
        // just the role resolved. The audit knows which account it authenticated as, but that account
        // is "the runtime role" only on a run over the runtime connection: on one over the migration
        // connection it is the deploy's account, its own grant rows exist, and judging them would
        // send somebody to revoke a privilege their deploy depends on.
        // Membership counts, and it is not a refinement — the same sentence
        // {@see SecuritySubjects::ownedByConnection()} already makes about RLS ownership, applied to
        // the other half of the same question. `GRANT CREATE ON SCHEMA public TO app_writer` plus
        // `GRANT app_writer TO app` gives `app` the right to create; the grant row names
        // `app_writer`, so a comparison on the grantee's NAME answers no for the arrangement most
        // deploys actually have, and the rule stays silent about a runtime role that can rebuild the
        // schema.
        //
        // The reachable set is the CLOSURE the role reading already computes, so no second walk of
        // the membership graph happens here and the two cannot come to disagree.
        return $this->auditedIsRuntime() === true
            && $this->runtimeRole !== null && $this->runtimeRole !== ''
            && ($grantee === $this->runtimeRole || in_array($grantee, $reachableFromRuntime, true));
    }

    /**
     * Whether the application deploys migrations on the connection it serves requests with.
     *
     * True also when the migration connection is unset while the runtime one is set: a project that
     * named one and not the other is telling us it has one connection, and the finding for that state
     * is the same one — a runtime role that holds DDL because the deploy needs it.
     *
     * One name migrating over its `direct` block is a second connection exactly when the block
     * authenticates as another identity. While the identities cannot be compared the answer stays
     * true, the advice for one connection, because nothing shows that the block is another account.
     */
    public function runtimeIsMigration(): bool
    {
        if ($this->runtime === null) {
            return false;
        }

        if ($this->migration !== null && $this->migration !== $this->runtime) {
            return false;
        }

        return $this->migration === null || ! $this->migrationDirect || ! $this->identitiesDiffer();
    }

    /**
     * Whether one account serves the requests and deploys the migrations, as far as the configuration
     * says.
     *
     * More than {@see self::runtimeIsMigration()}, which answers for one connection: two names that
     * authenticate as the same identity are one account as well.
     */
    public function isOneAccount(): bool
    {
        return $this->runtimeIsMigration()
            || ($this->runtimeIdentity !== null && $this->runtimeIdentity !== '' && $this->runtimeIdentity === $this->migrationIdentity);
    }

    /** Whether both identities are known and are not the same one. */
    private function identitiesDiffer(): bool
    {
        return $this->runtimeIdentity !== null && $this->runtimeIdentity !== ''
            && $this->migrationIdentity !== null && $this->migrationIdentity !== ''
            && $this->runtimeIdentity !== $this->migrationIdentity;
    }
}
