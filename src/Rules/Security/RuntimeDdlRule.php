<?php

declare(strict_types=1);

namespace Pushery\SQLens\Rules\Security;

use Override;
use Pushery\SQLens\Catalog\Objects\GrantOrigin;
use Pushery\SQLens\Contracts\DeclaresJudgedObjectTypes;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Rules\RuleVerdict;
use Pushery\SQLens\Rules\Suite;
use Pushery\SQLens\Severity\Severity;
use Pushery\SQLens\Subjects\SchemaObject;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * The application's runtime role may create objects — which is what turns an injected statement into
 * a schema change.
 *
 * This is the single most effective thing a project can do about SQL injection at the database layer,
 * and it is not a code change: run the application on a role that cannot perform DDL, and deploy
 * migrations on a different one. An injection that reaches a runtime role with `CREATE` can add a
 * table, a function, a trigger — a foothold that outlives the request and the deploy. The same
 * injection against a role holding only DML reads and writes rows, which is bad and is a different
 * incident.
 *
 * ## What it checks, and the honesty limit
 *
 * It reads PRIVILEGES, not behavior. A clean result here does not mean the application is safe from
 * injection; it means one specific consequence of one is off the table. The finding says so, because a
 * security rule that let a reader believe otherwise would be worse than none.
 *
 * ## Why an unconfigured project gets `undetermined` rather than a pass
 *
 * The rule needs to know which connection is the runtime one. Without `security.runtime_connection`
 * there is nothing to judge — and guessing would be worse than silence: on a project with one
 * connection the guess is right by accident, and on a project with five it names the wrong role and
 * sends somebody to revoke a privilege their deploy depends on.
 *
 * A project that genuinely runs everything on one connection says so by leaving both keys null, and
 * gets the finding that state deserves: the runtime role is the migration role, so it holds DDL by
 * necessity, and the fix is a second connection rather than a revoke.
 */
final class RuntimeDdlRule extends AbstractSchemaObjectSecurityRule implements DeclaresJudgedObjectTypes
{
    /**
     * Grants and the connecting role.
     *
     * Grants because that is where a privilege somebody granted lives — and the grant reading is
     * refusable on a managed database, which makes "no subject" an ordinary state here rather than a
     * check that ran.
     *
     * The ROLE because ownership is a DDL right for which **no grant exists**: an owner may `ALTER`
     * and `DROP` its tables outright, the privilege sits in `pg_class.relowner`, and no grant row
     * mentions it. Reading only grants there produces silence, and silence is what a role holding
     * nothing produces too. Same rule and same id, because it is the same question — a runtime
     * connection that can change the schema — asked of the other place the answer hides.
     *
     * The entry PostgreSQL writes for the owner once somebody else gets a right on the object is no
     * grant either, so the finding about the role speaks for it.
     *
     * @return non-empty-list<SchemaObjectType>
     */
    public function judgedObjectTypes(): array
    {
        return [SchemaObjectType::Grant, SchemaObjectType::Role];
    }

    public function id(): string
    {
        return 'SEC.PRIV.RUNTIME_DDL';
    }

    public function level(): Level
    {
        return Level::Capturable;
    }

    /**
     * Medium, and the reason is the catalog's own axis rather than a feeling about this rule.
     *
     * The `SEC.PRIV.*` family does not split on "reads privileges" versus "reads behavior" — every
     * member reads privileges. It splits on whether the privilege ESCAPES the database:
     * `ROLE_SUPERUSER`, `ROLE_BYPASSRLS`, `GRANT_ALL`, `GRANT_FILE`, `GRANT_SERVER_ADMIN` and
     * `GRANT_OPTION_STRUCTURAL` are high; `ROLE_CREATEROLE`, `GRANT_OPTION`, `GRANT_PROCESS`,
     * `GRANT_PUBLIC` and `CONNECTIONS_UNSEPARATED` are medium.
     *
     * DDL on the application's own database is broad and bounded, which puts it with
     * `ROLE_CREATEROLE` rather than with `ROLE_SUPERUSER`. The comparison that settles it is the one
     * next door: `GRANT_OPTION` is medium and `GRANT_OPTION_STRUCTURAL` is high, over the same
     * privilege, differing only in reach.
     *
     * The escalated case is not swallowed by this. A runtime role that also holds `SUPERUSER` or
     * `ALL PRIVILEGES` is reported at high by the rules that own those facts — so the severe
     * arrangement is reported severely, by the rule whose subject it is, instead of this one
     * inflating to cover a case it does not read.
     */
    public function severity(): Severity
    {
        return Severity::Medium;
    }

    /** @return list<Suite> */
    public function suites(): array
    {
        return [Suite::Audit];
    }

    /** @return list<RuleVerdict> */
    public function judgeSchemaObject(SchemaObject $object): array
    {
        if ($object->type === SchemaObjectType::Role) {
            return $this->judgeOwnership($object);
        }

        if ($object->type !== SchemaObjectType::Grant) {
            return [];
        }

        // Only what the runtime role itself holds. A grant to another role is another role's business,
        // and one to PUBLIC is already reported by SEC.PRIV.GRANT_PUBLIC — with a better message for it.
        if ($object->getBool('runtime_grantee') !== true) {
            return [];
        }

        // The `structural` stamp rather than a second derivation. This rule used to ask its own
        // question — `CREATE`, `TRUNCATE` or `ALTER SYSTEM` in the canonical list — and on MySQL that
        // is nearly the empty set: `TRUNCATE` and `ALTER SYSTEM` do not exist there, and `ALTER`,
        // `DROP`, `INDEX`, `CREATE ROUTINE` and `EVENT` all arrive under their own engine names. A
        // runtime connection that could rebuild every table and install a stored routine was reported
        // by nothing, and the rule looked like a rule with nothing to say.
        //
        // One definition, in the object, supplied per engine by the reader that knows its
        // vocabulary. Two definitions of one concept is how the second one goes stale unnoticed.
        if ($object->getBool('structural') !== true) {
            return [];
        }

        // What the role owns is one finding about the role, however many objects its entry stands on.
        if ($object->getBool('counted_with_its_owner') === true) {
            return [];
        }

        return [RuleVerdict::flag($this->message($object))];
    }

    /**
     * The half no grant row carries: the runtime role owns the application's tables or schemas, or has
     * the rights of a role that does.
     *
     * Membership counts here as it does for a grant: PostgreSQL lets a member of the owning role alter
     * and drop what that role owns. All of it is one finding, because it is one role to change.
     *
     * ## Why it speaks only when the run is looking at the runtime connection
     *
     * This branch judges the CONNECTING role. Pointed at the wrong connection it would report the
     * MIGRATION role as the runtime one and tell somebody to revoke exactly the privilege their
     * deploy needs, and the grant branch above has the same exposure: the connecting account's own
     * grant rows exist, which is why `runtime_grantee` is false on any run not over the runtime
     * connection.
     *
     * So it requires the run to have established that it is looking at the runtime connection.
     * `undetermined` there is deliberately silent rather than a second undetermined finding: the
     * project not having said which connection serves requests is already reported once, by
     * {@see UnseparatedConnectionsRule}, and saying it twice would make a reader chase two entries
     * to one missing config key.
     *
     * @return list<RuleVerdict>
     */
    private function judgeOwnership(SchemaObject $object): array
    {
        if ($object->getBool('connection_role') !== true || $object->getString('audited_is_runtime') !== 'yes') {
            return [];
        }

        $own = $this->ownedObjects($object->getInt('owned_tables'), $object->getInt('owned_schemas'));
        $reached = $this->ownedObjects($object->getInt('owned_tables_reached'), $object->getInt('owned_schemas_reached'));

        if ($own === '' && $reached === '') {
            return [];
        }

        $holds = [];
        $advice = [];

        if ($own !== '') {
            $holds[] = 'OWNS '.$own;
            $advice[] = 'Ownership follows whoever ran the migration that created the table, so this is the '
                .'ordinary result of deploying on the connection that serves requests: create a role for '
                .'migrations, let it own what this one owns, and give the runtime role only USAGE on the '
                .'schemas and DML on the tables.';
        }

        if ($reached !== '') {
            $owners = explode("\0", $object->getString('owners_reached') ?? '');
            $holds[] = sprintf('has the rights of %s, which %s %s', implode(' and ', $owners), count($owners) === 1 ? 'OWNS' : 'OWN', $reached);
            $advice[] = 'A member has the rights of the role it belongs to, so end that membership and grant the '
                .'runtime role what the application needs instead.';
        }

        return [RuleVerdict::flag(sprintf(
            'the runtime role %s %s, and an owner may ALTER and DROP them without any grant saying so — which '
            .'is why no privilege list shows this. A SQL injection that reaches this connection can therefore '
            .'change the schema rather than only the rows. %s',
            $object->qualifiedName,
            implode(', and it ', $holds),
            implode(' ', $advice),
        ))];
    }

    /** `3 application tables and 1 schema`, or an empty string for neither. */
    private function ownedObjects(?int $tables, ?int $schemas): string
    {
        $counted = [];

        if ($tables !== null && $tables > 0) {
            $counted[] = $tables.' application '.($tables === 1 ? 'table' : 'tables');
        }

        if ($schemas !== null && $schemas > 0) {
            $counted[] = $schemas.' '.($schemas === 1 ? 'schema' : 'schemas');
        }

        return implode(' and ', $counted);
    }

    private function message(SchemaObject $object): string
    {
        $shared = $object->getBool('runtime_is_migration') === true;
        $grantee = $object->getString('grantee') ?? '?';
        $runtime = $object->getString('runtime_role') ?? $grantee;

        return sprintf(
            'the runtime role %s holds %s on the %s %s%s, so a SQL injection that reaches this connection '
            .'can change the schema rather than only the rows: it can leave a table, a function or a '
            .'trigger behind, which outlives the request. %s This rule reads PRIVILEGES, not behavior — '
            .'a clean result here does not mean the application cannot be injected, only that one '
            .'consequence of it is off the table.',
            $runtime,
            $this->privilegeList($object),
            $object->getString('target_type') ?? 'object',
            $object->getString('target') ?? '?',
            $grantee === $runtime ? '' : ' through '.$grantee,
            $shared ? $this->sharedConnectionAdvice() : $this->separateConnectionAdvice($object),
        );
    }

    /**
     * What to do when the same connection deploys and serves — and it is not a revoke.
     *
     * The distinction decides whether the advice is usable at all: on a one-connection project the DDL
     * rights are there because the DEPLOY needs them, and revoking them breaks the next migration.
     */
    private function sharedConnectionAdvice(): string
    {
        return 'This project runs migrations on the same connection, so the role holds DDL by necessity '
            .'— the fix is a second connection for migrations, not a REVOKE that would break the next deploy.';
    }

    /**
     * What to do when the connections are already separate: the runtime role has too much.
     *
     * An owner's entry gets another answer than a grant. PostgreSQL treats an owner as holding every
     * grant option, so it can give itself back what was revoked, and the object has to change hands.
     * The same goes for the owner of the database, which is the one member of `pg_database_owner`: what
     * that role holds, such as the schema `public`, has to go to whoever deploys, with the database.
     */
    private function separateConnectionAdvice(SchemaObject $object): string
    {
        $target = $object->getString('statement_target') ?? '';
        $member = $object->getString('implicit_member');

        if ($member !== null) {
            $runtime = $object->getString('runtime_role') ?? '?';

            return sprintf('%s owns the database, which makes it the one member of %s. ', $member, $object->getString('grantee') ?? '?')
                .($member === $runtime
                    ? 'Hand the database to the role that deploys: '.StatementSpan::of('ALTER DATABASE <this database> OWNER TO <the role your migrations run as>;')
                    : sprintf('%1$s has the rights of %2$s through a membership, so end that and grant %1$s what the application needs instead.', $runtime, $member));
        }

        if ($object->getString('origin') === GrantOrigin::Owner->value) {
            return sprintf(
                'It holds that as the owner, and an owner can grant itself back whatever is revoked, so hand '
                .'the object to the role that deploys: %s',
                StatementSpan::naming('ALTER %s OWNER TO <the role your migrations run as>;', $target),
            );
        }

        return sprintf(
            'Revoke them once the migration connection is the one that deploys: %s',
            StatementSpan::naming(
                sprintf('REVOKE %s ON %%s FROM %%s;', $this->privilegeList($object)),
                $target,
                $object->getString('statement_grantee') ?? '',
            ),
        );
    }

    /**
     * What the grant carries that changes the schema, in names a reader can put in a `REVOKE`.
     *
     * Only those: the `USAGE` on the schema and the `SELECT` on the table are what the application
     * runs on, and a statement that revoked the whole grant would take them along.
     */
    private function privilegeList(SchemaObject $object): string
    {
        return str_replace(',', ', ', $object->getString('structural_privileges') ?? '');
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function limitations(): array
    {
        return [
            'compares the project\'s configured runtime connection against the catalog: a project that has not told SQLens which connection is the runtime one gets no answer here rather than a guessed one',
            'reads the privilege, not its use. A runtime role that can create objects and never does is reported the same way, because the finding is about what a compromise of that role would reach',
        ];
    }
}
