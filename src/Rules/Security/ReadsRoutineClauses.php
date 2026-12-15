<?php

declare(strict_types=1);

namespace Pushery\SQLens\Rules\Security;

/**
 * The clauses of a routine statement, read without its body, its string literals and its comments.
 *
 * A `SET search_path` that the body runs, or one that a comment mentions, is not the routine's own
 * setting. So string literals, dollar-quoted bodies and comments are blanked out byte for byte before
 * a clause is looked for, and an offset in the result is the same offset in the statement. Quoted
 * identifiers stay as written: they are matched only so that a quote inside one does not open a string.
 *
 * Both migration rules of the definer family read the path clause through here, so they agree on
 * which clause is the routine's and on what it does.
 */
trait ReadsRoutineClauses
{
    /** String literals, quoted identifiers, dollar-quoted bodies and comments, in one pass. */
    private const string NOT_CLAUSES = '/\$([A-Za-z_][A-Za-z0-9_]*|)\$.*?\$\1\$|\'(?:[^\']|\'\')*\'|"(?:[^"]|"")*"|--[^\n]*|\/\*.*?\*\//s';

    /**
     * The LAST path clause and the words that introduce its value: the leading `.*` is greedy, so the
     * match ends at the last clause, which is the one PostgreSQL keeps.
     */
    private const string LAST_PATH_CLAUSE = '/.*\bSET\s+search_path\s*(=|\bTO\b|\bFROM\s+CURRENT\b)/is';

    /** `TO DEFAULT`, which removes the setting from the routine instead of pinning a value. */
    private const string DEFAULT_VALUE = '/\A\s*DEFAULT(?![A-Za-z0-9_$])/i';

    /**
     * What the routine's own last `SET search_path` clause does: `none` when the statement has no such
     * clause, `default` for `TO DEFAULT`, which removes the setting, `current` for `FROM CURRENT`, which
     * pins the session's path without showing it, and `value` for a written path, which is then the
     * statement's text after the `=` or the `TO`.
     *
     * @return array{kind: 'none'|'default'|'current'|'value', value: string}
     */
    private function pathClauseOf(string $statement): array
    {
        if (preg_match(self::LAST_PATH_CLAUSE, $this->clausesOf($statement), $clause, PREG_OFFSET_CAPTURE) !== 1) {
            return ['kind' => 'none', 'value' => ''];
        }

        [$introducer, $at] = $clause[1];

        if (stripos($introducer, 'FROM') === 0) {
            return ['kind' => 'current', 'value' => ''];
        }

        $value = substr($statement, $at + strlen($introducer));

        return ['kind' => preg_match(self::DEFAULT_VALUE, $value) === 1 ? 'default' : 'value', 'value' => $value];
    }

    /**
     * The statement with its string literals, dollar-quoted bodies and comments blanked out, byte for
     * byte, so an offset in it is the same offset in the statement.
     */
    private function clausesOf(string $sql): string
    {
        return preg_replace_callback(
            self::NOT_CLAUSES,
            static fn (array $token): string => str_starts_with($token[0], '"') ? $token[0] : str_repeat(' ', strlen($token[0])),
            $sql,
        ) ?? $sql;
    }
}
