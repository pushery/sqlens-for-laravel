<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Contracts\DriverCanonicalization;

/**
 * Whether a new table holds no rows: whether its `CREATE TABLE` brings none, and whether a text fills it
 * from another source.
 *
 * A table that starts empty needs no room while a later statement rewrites it or builds an index on it.
 * Rows that stand in the text of an `INSERT … VALUES` do not count as a fill: there are as many as
 * somebody typed, and no size has to be estimated for them.
 *
 * Both answers come from the words of a text without its comments. With the grammar of a driver the string
 * literals are emptied first. Without it a word inside a string counts as well, which can only take a
 * table that is empty for one that is not.
 *
 * What a text does not show stays open, for example `insertUsing()` of the query builder in a migration
 * the pre-scan kept from running, rows that PHP reads and writes one by one (`chunk()`, `get()`,
 * `lazyById()`), a text that is put together at run time, a function or procedure of the database,
 * `EXECUTE` inside a `DO` block, a partition that is attached with its rows, and a migration the pre-scan
 * kept from running that fills a table another migration creates.
 *
 * @internal
 */
final readonly class EmptyCreates
{
    /**
     * A word no name or string literal opens: `"table"` is a column, and `'table'` is a value.
     */
    private const string UNQUOTED = '(?<!["\'`.])';

    /**
     * Whether a `CREATE TABLE` gives an empty table: somebody read its column list, no query and no
     * prepared statement fills it, and no `TABLE <name>` behind the list copies one into it.
     *
     * @param  list<ColumnDefinition>|null  $columns  the columns the classifier read, or null where it
     *                                                read no list
     * @param  string  $sql  the statement without its comments
     */
    public static function createsEmpty(?array $columns, string $sql, ?DriverCanonicalization $syntax = null): bool
    {
        if ($columns === null) {
            return false;
        }

        $words = self::words($sql, $syntax);

        return preg_match('/\bselect\b|\bas\s+execute\b/i', $words) === 0
            && preg_match('/'.self::UNQUOTED.'\btable\b/i', self::behindColumnList($words)) === 0;
    }

    /**
     * Whether a text holds a word that writes rows, so a reader can leave out every other statement.
     */
    public static function mayWrite(string $sql): bool
    {
        return preg_match('/\b(?:insert|replace|merge|copy)\b|\bload\s+(?:data|xml)\b/i', $sql) === 1;
    }

    /**
     * Whether one statement brings rows from another source into the table, which it names as its
     * target by the last part of the name, whatever its case, quoted or not and under any schema.
     *
     * `COPY … FROM`, `LOAD DATA`, `LOAD XML` and `MERGE INTO` bring a source with them. An `INSERT` or
     * a `REPLACE` has one in a query or a table. A table the statement only reads is not filled by it.
     * A text no pattern can be matched against counts as filling the table.
     *
     * @param  string  $sql  one statement without its comments
     * @param  string  $table  the table, with or without its schema
     */
    public static function fills(string $sql, string $table, ?DriverCanonicalization $syntax = null): bool
    {
        $words = self::words($sql, $syntax);
        $parts = explode('.', $table);
        $name = preg_quote(trim($parts[count($parts) - 1], '"`'), '/');

        if ($name === '') {
            return false;
        }

        // What stands between a keyword and the name, which a quote needs no space in front of.
        $gap = '(?:\s+|(?=["`]))';
        $target = $gap.'(?:(?:"[^"]*"|`[^`]*`|[\w$]+)\s*\.\s*)*(?:"'.$name.'"|`'.$name.'`|'.$name.'(?![\w$.]))';

        // `COPY` only where it opens a statement: `ALGORITHM=COPY` is how MySQL rebuilds a table.
        $bringing = [
            '(?:^|;)\s*copy(?:\s+binary)?'.$target.'\s*(?:\([^()]*\)\s*)?from\b',
            '\bload\s+(?:data|xml)\b.*?\binto\s+table'.$target,
            '\bmerge\s+into(?:\s+only)?'.$target,
        ];

        if (preg_match('/'.implode('|', $bringing).'/ius', $words) !== 0) {
            return true;
        }

        $writing = '\b(?:insert|replace)(?:\s+(?:low_priority|delayed|high_priority|ignore))*(?:\s+into)?'.$target;

        return preg_match('/'.$writing.'/iu', $words) !== 0
            && preg_match('/'.self::UNQUOTED.'\b(?:select|table)\b/iu', $words) !== 0;
    }

    private static function words(string $sql, ?DriverCanonicalization $syntax): string
    {
        return $syntax instanceof DriverCanonicalization ? StringLiteralMask::forDriver($syntax)->apply($sql) : $sql;
    }

    /**
     * What stands behind the parenthesis that closes the column list. Where none closes it is the whole
     * statement, whose own `TABLE` then keeps it from counting as empty. A parenthesis inside a string
     * or a quoted name is part of it and closes nothing.
     */
    private static function behindColumnList(string $sql): string
    {
        preg_match_all('/\'(?:[^\']|\'\')*\'|"[^"]*"|`[^`]*`|[()]/', $sql, $matches, PREG_OFFSET_CAPTURE);
        $depth = 0;

        foreach ($matches[0] as [$token, $at]) {
            if ($token === '(') {
                $depth++;
            } elseif ($token === ')' && --$depth === 0) {
                return substr($sql, $at + 1);
            }
        }

        return $sql;
    }
}
