<?php

declare(strict_types=1);

namespace Pushery\SQLens\Rules\Security;

use Override;
use Pushery\SQLens\Levels\Level;
use Pushery\SQLens\Rules\Suite;
use Pushery\SQLens\Security\StatementExcerpt;
use Pushery\SQLens\Severity\Severity;
use Pushery\SQLens\Subjects\MigrationStatementView;

/**
 * A `SECURITY DEFINER` routine created without pinning its `search_path`.
 *
 * The routine runs with the privileges of whoever owns it rather than whoever calls it — usually the
 * migration role, which usually holds a great deal. That is the whole point of `SECURITY DEFINER`
 * and it is fine. What is not fine is leaving the name resolution to the caller: `search_path` is a
 * session setting, so an unqualified `orders` inside the body means whatever the CALLER's path says
 * it means. A caller who can create a table in a schema earlier on that path decides what the
 * privileged routine executes.
 *
 * The escalation needs nothing exotic — no injection, no bug in the function. It needs a
 * `CREATE TABLE` in a schema the caller controls and a call to a function that was never told where
 * to look.
 *
 * ## High, one step below the catalog rule for the same state
 *
 * The catalog siblings read a routine that already exists. {@see RoutineDefinerRule} is Low: the
 * routine pins its path, which is the right construction and a fact a reviewer needs. The
 * {@see RoutineDefinerUnsafePathRule} is Medium: the pinned path still names a schema somebody else
 * can write. {@see RoutineDefinerMutablePathRule} is Critical: no path is pinned, on a live server,
 * and anyone holding EXECUTE runs code as the owner today.
 *
 * This rule finds that last state one step earlier, in the migration that would create it. High
 * rather than Critical, because nothing is exposed yet: the migration has not run, and the fix is an
 * edit to the file before it does. Once it has run, the catalog rule reports the routine at Critical.
 *
 * ## Silent on MySQL by DATA, not by a driver check
 *
 * `SecurityRuleSet` is appended by both drivers on purpose, and its docblock states the rule: an
 * engine a rule has nothing to say on must fall out of what the statement CONTAINS, so silence is a
 * property of the data rather than a per-driver list somebody has to remember to update.
 *
 * That holds here without needing an exception. MySQL routines are declared `SQL SECURITY DEFINER`;
 * PostgreSQL's is `[EXTERNAL] SECURITY DEFINER`, never with `SQL` in front. So the rule stands down
 * on any statement carrying `SQL SECURITY`, and every MySQL routine falls out — which is correct
 * rather than merely convenient, because MySQL has no `search_path` and the question this rule asks
 * does not exist there. MySQL's own definer risk is a different question with a different answer,
 * and it does not belong under this id.
 *
 * The exclusion is a check of its own rather than a lookbehind on the pattern beside it, and the
 * reason is in that constant's docblock: PCRE lookbehind is fixed-width, so the tidy spelling would
 * have silenced `SQL SECURITY` and not `SQL  SECURITY`.
 */
final class DefinerWithoutSearchPathRule extends AbstractMigrationSecurityRule
{
    use ReadsRoutineClauses;

    /**
     * The clause this rule is about. `EXTERNAL SECURITY DEFINER` — valid PostgreSQL for a
     * C-language function — matches too, correctly.
     */
    private const string SECURITY_DEFINER = '/\bSECURITY\s+DEFINER\b/i';

    /**
     * MySQL's spelling, matched only in order to stand down.
     *
     * Written as its own check rather than as a lookbehind on the pattern above, because PCRE
     * lookbehind is fixed-width and `SQL\s+` is not: the tidy-looking `(?<!SQL\s)` would silently
     * fail to exclude `SQL  SECURITY DEFINER`, and a rule firing on every MySQL routine would be
     * both wrong and loud. Two named checks cost one line and cannot do that.
     */
    private const string MYSQL_SQL_SECURITY = '/\bSQL\s+SECURITY\b/i';

    /**
     * A language clause, taken out of a copy before MySQL's spelling is looked for.
     *
     * PostgreSQL's natural order for an SQL function is `LANGUAGE sql SECURITY DEFINER`, and there
     * `sql SECURITY` reads as MySQL's `SQL SECURITY`: the rule stood down on exactly the commonest
     * form. MySQL may write its own `LANGUAGE SQL` characteristic too, before or after `SQL SECURITY`,
     * so with the language clause gone its `SQL SECURITY` is still there and PostgreSQL's is not.
     */
    private const string LANGUAGE_CLAUSE = '/\bLANGUAGE\s+\w+/i';

    public function id(): string
    {
        return 'SEC.PRIV.ROUTINE_DEFINER_NO_PATH_IN_MIGRATION';
    }

    /** Level 0 like the rest of the suite: gated by `security.min_severity`, never by strictness. */
    public function level(): Level
    {
        return Level::Capturable;
    }

    public function severity(): Severity
    {
        return Severity::High;
    }

    /** @return list<Suite> */
    #[Override]
    public function suites(): array
    {
        return [Suite::Lint, Suite::Security];
    }

    /**
     * @return list<string>
     */
    #[Override]
    public function limitations(): array
    {
        return [
            'reads the statement, not the body: a routine whose every reference is already '
            .'schema-qualified is safe in practice and is still reported, because whether the next '
            .'edit stays qualified is not something the statement can promise',
            'does not judge the path that IS pinned — a path that does not end with pg_temp is the '
            .'subject of SEC.PRIV.ROUTINE_DEFINER_UNSAFE_PATH_IN_MIGRATION, and one that names a writable '
            .'schema the subject of SEC.PRIV.ROUTINE_DEFINER_UNSAFE_PATH',
            'says nothing about routines that already exist in the database; a live catalog is the '
            .'audit suite\'s subject',
        ];
    }

    protected function judge(MigrationStatementView $statement): ?string
    {
        $canonical = $statement->canonical;
        $clauses = $this->clausesOf($canonical);

        // MySQL first: its routines are always `SQL SECURITY {DEFINER|INVOKER}`, and it has no
        // search_path for this rule to ask about. Standing down here is what keeps the silence a
        // property of the statement rather than of a driver check the ruleset deliberately avoids.
        if (preg_match(self::MYSQL_SQL_SECURITY, preg_replace(self::LANGUAGE_CLAUSE, '', $clauses) ?? $clauses) === 1) {
            return null;
        }

        if (preg_match(self::SECURITY_DEFINER, $clauses) !== 1) {
            return null;
        }

        // A written path pins one, in either spelling: `SET search_path = …` and `SET search_path TO …`
        // are the same clause. Whether its value is safe is a question with ids of its own, so each
        // can be silenced apart: where the path puts pg_temp is DefinerUnsafePathInMigrationRule, and
        // whether a schema in it is writable by somebody else is the catalog's
        // RoutineDefinerUnsafePathRule.
        $kind = $this->pathClauseOf($canonical)['kind'];

        if ($kind === 'value') {
            return null;
        }

        if ($kind === 'current') {
            return sprintf(
                'this migration creates a SECURITY DEFINER routine whose search_path is taken FROM CURRENT. '
                .'The path it pins is the migration session\'s own, which the statement does not show, and '
                .'a migration session\'s path rarely ends with pg_temp: the CALLER\'s temporary schema is then '
                .'searched for tables, views and types before it, while the routine runs with its OWNER\'s '
                .'privileges. Write the path the routine needs, ending with pg_temp, or declare the routine '
                .'SECURITY INVOKER if it does not need the owner\'s rights. The rule\'s page carries the exact '
                .'clause. Statement: %s',
                StatementExcerpt::of($canonical),
            );
        }

        return sprintf(
            'this migration creates a SECURITY DEFINER routine without pinning its search_path.%s The '
            .'routine runs with its OWNER\'s privileges — here, the role that runs migrations — '
            .'while an unqualified name inside it resolves against the CALLER\'s search_path. A '
            .'caller who can create an object in a schema earlier on their path therefore chooses '
            .'what the privileged routine executes, and needs no injection to do it. Add a '
            .'SET search_path clause naming only schemas the owner controls and ending with pg_temp '
            .'(and schema-qualify what the body touches), or declare the routine SECURITY INVOKER if it '
            .'does not need the owner\'s rights. The rule\'s page carries the exact clause. Statement: %s',
            $kind === 'default' ? ' SET search_path TO DEFAULT removes the setting from the routine instead of '
                .'pinning a path.' : '',
            StatementExcerpt::of($canonical),
        );
    }
}
