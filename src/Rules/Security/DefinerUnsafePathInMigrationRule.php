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
 * A `SECURITY DEFINER` routine whose pinned `search_path` does not end with `pg_temp`.
 *
 * {@see DefinerWithoutSearchPathRule} asks whether a migration pins the path of a definer routine at
 * all. This rule asks the half of the next question that the statement can answer by itself: where
 * the path puts the caller's own temporary schema.
 *
 * PostgreSQL searches the session's temporary schema for tables, views, sequences and types before
 * every schema in the path, unless the path names it as `pg_temp`, and then it is searched where it
 * is named. So a path that leaves it out does not leave it out, and the empty path `''` is no
 * exception: in each case a caller creates a temporary table with a name the routine uses
 * unqualified, and the routine reads and writes that table with its owner's privileges. Only a path
 * whose last entry is `pg_temp` closes it. Functions and operators are never looked up there, so the
 * substitution is a relation's or a type's.
 *
 * The other half, whether a schema in the path is writable by somebody other than the owner, needs
 * the grants of a server, and {@see RoutineDefinerUnsafePathRule} answers it from the catalog. That
 * rule reports both halves on a routine that already exists; this one reports the first half in the
 * migration that would create it.
 *
 * ## Medium, the catalog rule's weight
 *
 * The migration rules of this family sit one step below the catalog state they predict, because
 * nothing is exposed before the migration runs. The catalog rule weighs two conditions at Medium,
 * and one of them needs somebody to hold `CREATE` on a schema in the path. The temporary schema needs
 * no grant beyond the `TEMPORARY` privilege every role holds on a database by default. That is the
 * sharper half, so this rule keeps Medium rather than stepping below it.
 *
 * ## The value is read the way PostgreSQL reads it
 *
 * The value list is read entry by entry. An unquoted name is folded to lower case, a double-quoted
 * one is taken as written, and a string literal is one name: PostgreSQL quotes a string literal in a
 * `search_path` list as a single identifier, so `SET search_path = 'pg_catalog, pg_temp'` pins one
 * schema whose name contains a comma, and `pg_temp` is not in that path at all. A value this reading
 * does not cover, a dollar-quoted string or an escape string among them, leaves the rule silent.
 *
 * String literals, dollar-quoted bodies and comments are taken out before the clause is looked for,
 * so a `SET search_path` inside a routine's body is not mistaken for the routine's own clause. When
 * the statement pins the path twice, the last clause is the one PostgreSQL keeps.
 *
 * `SET search_path FROM CURRENT` takes the migration session's path, which the statement does not
 * show, and `SET search_path TO DEFAULT` removes the setting rather than pinning one. Both are
 * {@see DefinerWithoutSearchPathRule}'s subject, which reads the clause through the same
 * {@see ReadsRoutineClauses}.
 */
final class DefinerUnsafePathInMigrationRule extends AbstractMigrationSecurityRule
{
    use ReadsRoutineClauses;

    /**
     * The clause the family is about, `EXTERNAL SECURITY DEFINER` included. MySQL's `SQL SECURITY
     * DEFINER` matches too and changes nothing: MySQL has no search_path, so no MySQL statement
     * carries the clause this rule reads, and the rule is silent there by what the statement holds.
     */
    private const string SECURITY_DEFINER = '/\bSECURITY\s+DEFINER\b/i';

    /**
     * One entry of the value list, at the offset: a double-quoted name, a string literal or an
     * unquoted name, followed by whitespace, a comma, the end of the statement, or what ends a clause.
     */
    private const string ENTRY = '/\G\s*(?:"((?:[^"]|"")*)"|\'((?:[^\']|\'\')*)\'|([A-Za-z_\x80-\xFF][A-Za-z0-9_$\x80-\xFF]*))(?=[\s,;)]|$)\s*(,?)/';

    public function id(): string
    {
        return 'SEC.PRIV.ROUTINE_DEFINER_UNSAFE_PATH_IN_MIGRATION';
    }

    /** Level 0 like the rest of the suite: gated by `security.min_severity`, never by strictness. */
    public function level(): Level
    {
        return Level::Capturable;
    }

    public function severity(): Severity
    {
        return Severity::Medium;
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
            'judges where the pinned path puts pg_temp, not who may write to the schemas it names: '
            .'that needs the grants of a server, and SEC.PRIV.ROUTINE_DEFINER_UNSAFE_PATH reports it on '
            .'a routine that exists',
            'reads only a statement that says SECURITY DEFINER: an ALTER FUNCTION that changes the path '
            .'of a routine an earlier migration made a definer is not judged',
            'a path set FROM CURRENT is the migration session\'s and is not in the statement, and TO '
            .'DEFAULT removes the setting instead of pinning a path; neither is judged here, and a value '
            .'written as a dollar-quoted or escape string leaves the rule silent',
            'says nothing about routines that already exist in the database; a live catalog is the '
            .'audit suite\'s subject',
        ];
    }

    protected function judge(MigrationStatementView $statement): ?string
    {
        $canonical = $statement->canonical;

        if (preg_match(self::SECURITY_DEFINER, $this->clausesOf($canonical)) !== 1) {
            return null;
        }

        // No path at all, TO DEFAULT and FROM CURRENT are the sibling's subject: none of them writes a
        // path this rule could read.
        $clause = $this->pathClauseOf($canonical);

        if ($clause['kind'] !== 'value') {
            return null;
        }

        $path = $this->entriesOf($clause['value']);

        if ($path === null) {
            return null;
        }

        if ($path['last'] === 'pg_temp') {
            return null;
        }

        return sprintf(
            'this migration creates a SECURITY DEFINER routine whose search_path (%s) does not end with '
            .'pg_temp. pg_temp is the CALLER\'s own temporary schema, and PostgreSQL searches it for '
            .'tables, views and types before every schema in the path unless the path names it, so a '
            .'path that leaves it out, the empty one included, does not keep it out. A caller creates a '
            .'temporary table with a name the routine uses unqualified, and the routine reads and writes '
            .'that table with its OWNER\'s privileges, without anyone granting the caller anything.%s End '
            .'the path with pg_temp: a SET search_path clause that names the schemas the routine needs '
            .'and then pg_temp. The rule\'s page carries the exact clause. Statement: %s',
            $path['written'],
            $path['quotedList'] ? ' A quoted value is one schema name: PostgreSQL does not split it at '
                .'the comma, so pg_temp inside the quotes is not an entry of this path.' : '',
            StatementExcerpt::of($canonical),
        );
    }

    /**
     * The value list at the start of `$value`: its last entry as PostgreSQL names it, the list as the
     * statement writes it, and whether a string literal in it holds a comma. Null for a value this
     * reading does not cover.
     *
     * @return array{last: string, written: string, quotedList: bool}|null
     */
    private function entriesOf(string $value): ?array
    {
        $quotedList = false;
        $offset = 0;

        do {
            if (preg_match(self::ENTRY, $value, $entry, 0, $offset) !== 1) {
                return null;
            }

            $offset += strlen($entry[0]);
            $token = ltrim($entry[0]);
            $literal = str_starts_with($token, "'");
            $quotedList = $quotedList || ($literal && str_contains($entry[2], ','));
            $last = str_starts_with($token, '"') ? str_replace('""', '"', $entry[1])
                : ($literal ? str_replace("''", "'", $entry[2]) : strtolower($entry[3]));
        } while ($entry[4] === ',');

        return ['last' => $last, 'written' => trim(substr($value, 0, $offset)), 'quotedList' => $quotedList];
    }
}
