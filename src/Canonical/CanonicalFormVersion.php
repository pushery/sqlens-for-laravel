<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Contracts\DeclaresReservedWords;

/**
 * The canonical form is a versioned contract, not an implementation detail —
 * kin to the baseline / debt-ledger formats. The version travels with every
 * canonical statement so the later drift comparator can interpret
 * comparisons across time, and so an artifact produced by an unknown version is
 * a named undetermined case rather than a silently mis-read string.
 */
final readonly class CanonicalFormVersion
{
    /**
     * The version this build of the canonicalizer produces. Bumps on any change to the canonical
     * form — including one that only adds a keyword.
     *
     * The "only a keyword" exemption was considered and rejected, and the reason is what the
     * version is FOR. A consumer comparing two artifacts sees bytes, not causes: it cannot tell a
     * new normalization stage from a keyword list that grew, only that the same input now produces
     * a different string. A version that exempted the second kind would therefore mean "comparable"
     * while the artifacts are not — which is the single question it exists to answer.
     *
     * Bumping is cheap by construction: {@see self::isKnown()} accepts every version up to CURRENT,
     * so older artifacts stay readable. A number that moves often and means something is worth more
     * than one that stays at 1 and means nothing.
     *
     * Went to 2 for the three keyword extensions that had already changed the form without saying
     * so — once, not once per extension: the point is that the CURRENT form differs from form 1,
     * not how many commits it took to get there.
     *
     * Went to 3 for `SCHEMA`, added to the PostgreSQL list so `DROP SCHEMA` could match a signature
     * and reach a rule. It is the fourth keyword extension and the first to arrive with its bump
     * attached — the paragraph above describes the other three, which is a warning this one nearly
     * repeated. Measured before and after, and the drift is not theoretical:
     *
     *     alter table "users" add column schema varchar(255)
     *       form 2 -> ALTER TABLE users ADD COLUMN schema VARCHAR(255)
     *       form 3 -> ALTER TABLE users ADD COLUMN SCHEMA VARCHAR(255)
     *
     *     create table "schema" (id bigint)
     *       form 2 -> CREATE TABLE schema (id BIGINT)
     *       form 3 -> CREATE TABLE "schema" (id BIGINT)
     *
     * Both lines are the casing stage's output. Through the whole pipeline the first statement is
     * not classified today: the unquoted column `schema` reads as the keyword, and it ends as an
     * `ambiguous_target` failure.
     *
     * Both are more correct — an identifier colliding with a keyword keeps its quotes, which is
     * what makes it unambiguous — and both change the STRING, which is all a fingerprint compares.
     * A project with a column named `schema` would otherwise have seen its ledger report drift that
     * nothing in its own tree caused.
     *
     * Went to 4 for the GENERATED-column vocabulary — `ALWAYS`, `GENERATED`, `STORED` and `VIRTUAL`,
     * in both driver lists. It is the fifth keyword extension and the second to arrive with its bump
     * attached rather than after the fact.
     *
     * Why these four were missing is the same reason the query vocabulary was: the keyword guard's
     * corpus is generated from the SCHEMA builder, and `GENERATED ALWAYS AS IDENTITY` is written by
     * hand or through `->change()`, never by the builder's ordinary path. So no corpus statement ever
     * carried them. Measured before and after:
     *
     *     create table t (id int generated always as identity, c int generated always as (b * 2) stored)
     *       form 3 -> CREATE TABLE t (id int generated always AS IDENTITY, c int generated always AS (b * 2) stored)
     *       form 4 -> CREATE TABLE t (id int GENERATED ALWAYS AS IDENTITY, c int GENERATED ALWAYS AS (b * 2) STORED)
     *
     * Only `AS` and `IDENTITY` folded before, so the same DDL in two casings produced two canonical
     * strings — two fingerprints for one statement, and a baseline entry that stopped matching the
     * moment somebody reformatted a migration. The words appear in no shipped rule pattern (measured,
     * with a control), so nothing was mis-reported; what moved was the fingerprint.
     *
     * Went to 5 for the bare words PostgreSQL folds. An unquoted name that was not a keyword was left
     * exactly as written, so one table had as many canonical forms as it had spellings, while the
     * server creates the same object from all of them. Measured before and after:
     *
     *     CREATE TABLE Orders (id integer)
     *       form 4 -> CREATE TABLE Orders (id INTEGER)
     *       form 5 -> CREATE TABLE orders (id INTEGER)
     *
     *     CREATE TABLE "orders" (id integer)
     *       form 4 -> CREATE TABLE orders (id INTEGER)
     *       form 5 -> CREATE TABLE orders (id INTEGER)
     *
     * The second did not move and the first now agrees with it. MySQL does not fold, because whether
     * `Orders` and `orders` are one table there depends on `lower_case_table_names`, and none of its
     * forms moved. The keyword lists did not change either, so the guard that pins them records form
     * 5 with the same lists as form 4.
     *
     * Form 5 also folds ASCII only, in a qualified name as much as in a bare one. Measured on
     * PostgreSQL 18.0 with a UTF-8 database, `create table Élan (Id int)` creates `Élan` with a
     * column `id`: the server downcases A to Z and nothing else. `mb_strtolower` had folded the `É`
     * too, so `Élan` and `"élan"`, two tables, shared a form. It went in before form 5 was
     * released, so it is part of 5 rather than a 6.
     *
     * Went to 6 for MySQL's backslash escape. Three stages each carried a scanner of their own for
     * quoted spans, and each knew only the doubled delimiter, so a literal Laravel writes through
     * `addslashes()` ended at its `\'` and the rest of the statement read as a literal that never
     * closes. Measured before and after, on what Laravel's MySQL grammar writes for a column comment
     * with an apostrophe:
     *
     *     create table `settings` (`key` varchar(255) not null comment 'the setting\'s key', `value` text not null, primary key (`key`))
     *       form 5 -> CREATE TABLE settings (`key` VARCHAR(255) NOT NULL comment 'the setting\'s KEY', `value` text not null, primary key (`key`))
     *       form 6 -> CREATE TABLE settings (`key` VARCHAR(255) NOT NULL comment 'the setting\'s key', value TEXT NOT NULL, PRIMARY KEY (`key`))
     *
     * PostgreSQL does not escape with a backslash, so none of its forms moved, and neither did the
     * keyword lists. The stages now share {@see QuotedSpan}, which asks the driver.
     *
     * Went to 7 for `CHECK`, added to the MySQL list so `DROP CHECK <k>` and an unnamed
     * `ADD CHECK (…)` match signatures of their own. Without it the word arrived as an identifier,
     * and the bare `DROP <c>` and `ADD <c>` read it as a column called `check`: a dropped column with
     * its data, reported for a migration that drops a constraint. Measured before and after:
     *
     *     alter table orders drop check orders_total_check
     *       form 6 -> ALTER TABLE orders DROP check orders_total_check
     *       form 7 -> ALTER TABLE orders DROP CHECK orders_total_check
     *
     *     alter table `orders` add `check` int
     *       form 6 -> ALTER TABLE orders ADD check INT
     *       form 7 -> ALTER TABLE orders ADD `check` INT
     *
     * The first is now a dropped constraint rather than a dropped column. The second keeps its quotes
     * because the name collides with a keyword, which is what tells it apart from the keyword. The
     * PostgreSQL list already carried the word, so none of its forms moved.
     *
     * Went to 8 for the words the server reserves. A name was quoted only when it collided with the
     * canonicalizer's own keyword list, and the server reserves more than that list holds: 62 of
     * PostgreSQL 18's 101 reserved words and 182 of MySQL 8.4's 262 were written bare, and every one
     * of them is a syntax error bare. The form reaches suggestions, so a remediation over a table
     * called `group` did not parse. A driver now declares its server's reserved set
     * ({@see DeclaresReservedWords}), and a name from it keeps its quotes.
     * The keyword lists did not change, so no keyword folds differently. Measured before and after:
     *
     *     create index "group_name_index" on "group" ("name")
     *       form 7 -> CREATE INDEX group_name_index ON group (name)
     *       form 8 -> CREATE INDEX group_name_index ON "group" (name)
     *
     *     alter table `players` add `rank` int not null
     *       form 7 -> ALTER TABLE players ADD rank INT NOT NULL
     *       form 8 -> ALTER TABLE players ADD `rank` INT NOT NULL
     *
     * Only a statement that names such an object moves; `CREATE TABLE orders` reads as it did.
     *
     * Went to 9 for `ANALYZE`, added to both keyword lists so that the statement leads with a keyword
     * and reaches the lead fallback, which reads it as {@see StatementKind::Unknown}. Before, it had
     * no canonical form at all and made its whole migration undetermined. Both servers reserve the
     * word, so a name spelled with it kept its quotes already; what moves is the word where it is
     * syntax:
     *
     *     analyze orders
     *       form 8 -> no canonical form (unrecognized_statement_form)
     *       form 9 -> ANALYZE orders
     *
     *     alter table `orders` analyze partition p0
     *       form 8 -> ALTER TABLE orders analyze partition p0
     *       form 9 -> ALTER TABLE orders ANALYZE partition p0
     *
     * The second is MySQL's partition maintenance. A `VACUUM` and MySQL's `OPTIMIZE TABLE` stay out
     * on purpose, for the reason {@see StatementKind} gives.
     *
     * Went to 10 for `VACUUM`, `FULL`, `CLUSTER`, `REINDEX`, `REFRESH` and `VERBOSE` in the
     * PostgreSQL list and `OPTIMIZE` in the MySQL list, so that the signatures can read the
     * maintenance statements that rewrite a table or rebuild what it carries. Before, each had no
     * canonical form and made its whole migration undetermined; a `VACUUM FULL`, a `CLUSTER` and an
     * `OPTIMIZE TABLE` are {@see StatementKind::RebuildTable} now, a `REINDEX` and a `REFRESH
     * MATERIALIZED VIEW` have kinds of their own, and a plain `VACUUM` is `Unknown`. PostgreSQL
     * accepts neither `FULL` nor `VERBOSE` as a bare table name, and MySQL reserves `OPTIMIZE`, so a
     * name spelled with one of them kept its quotes already. What moves is the word where it is
     * syntax:
     *
     *     vacuum full orders
     *       form 9  -> no canonical form (unrecognized_statement_form)
     *       form 10 -> VACUUM FULL orders
     *
     *     reindex table concurrently orders
     *       form 9  -> no canonical form (unrecognized_statement_form)
     *       form 10 -> REINDEX TABLE CONCURRENTLY orders
     *
     *     alter table "orders" replica identity full
     *       form 9  -> ALTER TABLE orders replica IDENTITY full
     *       form 10 -> ALTER TABLE orders replica IDENTITY FULL
     *
     *     alter table `orders` optimize partition p0
     *       form 9  -> ALTER TABLE orders optimize partition p0
     *       form 10 -> ALTER TABLE orders OPTIMIZE partition p0
     *
     * PostgreSQL reserves none of `VACUUM`, `CLUSTER`, `REINDEX` and `REFRESH`, so a table may carry
     * one of the names. It is still read as one, and like `schema` in form 3 it keeps its quotes now:
     *
     *     create table "vacuum" (id bigint)
     *       form 9  -> CREATE TABLE vacuum (id BIGINT)
     *       form 10 -> CREATE TABLE "vacuum" (id BIGINT)
     *
     * Went to 11 for `RESET` in the PostgreSQL list, so that the statement leads with a keyword and
     * reaches the lead fallback, which reads it as {@see StatementKind::SessionSetting}, as it reads
     * a `SET`. Before, it had no canonical form and made its whole migration undetermined.
     * PostgreSQL does not reserve the word, so a name spelled with it is still read as one, and like
     * `vacuum` in form 10 it keeps its quotes now:
     *
     *     reset lock_timeout
     *       form 10 -> no canonical form (unrecognized_statement_form)
     *       form 11 -> RESET lock_timeout
     *
     *     create table "reset" (id bigint)
     *       form 10 -> CREATE TABLE reset (id BIGINT)
     *       form 11 -> CREATE TABLE "reset" (id BIGINT)
     *
     * MySQL knows `RESET` only as an administration command, and its list did not change.
     *
     * Went to 12 for `DO` in the PostgreSQL list, so that an anonymous code block leads with a keyword
     * and reaches the lead fallback, which reads it as {@see StatementKind::Unknown}. Before, it had no
     * canonical form and made its whole migration undetermined, so the `#[DoBlockPrivilege]` a
     * migration declares for its block was keyed to no statement. PostgreSQL reserves the word, so a
     * name spelled with it kept its quotes already; what moves is the word where it is syntax, in the
     * block itself and in the conflict clause of an upsert:
     *
     *     do $$ begin perform 1; end $$
     *       form 11 -> no canonical form (unrecognized_statement_form)
     *       form 12 -> DO $$ begin perform 1; end $$
     *
     *     insert into "orders" ("id") values (1) on conflict do nothing
     *       form 11 -> INSERT INTO orders (id) VALUES (1) ON conflict do nothing
     *       form 12 -> INSERT INTO orders (id) VALUES (1) ON conflict DO nothing
     *
     * The MySQL list did not change.
     *
     * Went to 13 for `REPLACE` in the MySQL list, so that the statement leads with a keyword, a
     * signature reads its table and it is {@see StatementKind::Dml}, as an `INSERT` is. Before, it had
     * no canonical form and made its whole migration undetermined. MySQL reserves the word, so a name
     * spelled with it kept its quotes already; what moves is the word where it is syntax, which is
     * also the function of that name and `CREATE OR REPLACE`:
     *
     *     replace into `orders` (`total`) values (1)
     *       form 12 -> no canonical form (unrecognized_statement_form)
     *       form 13 -> REPLACE INTO orders (total) VALUES (1)
     *
     *     update `orders` set `phone` = replace(`phone`, '-', '') where `id` = 1
     *       form 12 -> UPDATE orders SET phone = replace(phone, '-', '') WHERE id = 1
     *       form 13 -> UPDATE orders SET phone = REPLACE(phone, '-', '') WHERE id = 1
     *
     * The same step took `PARTITION` into that list. Before, the word reached the signatures as a name,
     * so a dropped partition read as a dropped column called `partition` and an added one as an added
     * column. Both are an `ALTER TABLE` on the table now. MySQL reserves this word as well:
     *
     *     alter table `orders` drop partition `p2025`
     *       form 12 -> ALTER TABLE orders DROP partition p2025   (drop_column, column partition)
     *       form 13 -> ALTER TABLE orders DROP PARTITION p2025   (alter_table)
     *
     * PostgreSQL has neither statement, and its list did not change. What moves there is an escape string
     * that goes on in a later line: it is one literal, so the line end between its parts stays, which was
     * a blank in form 12.
     *
     * On both engines a column may stand behind its schema and its table since the same step. A name of
     * three parts was refused before, wherever it stood, and Laravel writes one beside every change to a
     * table in a schema:
     *
     *     comment on column "audit"."logs"."name" is null
     *       form 12 -> no canonical form (too_many_qualification_levels)
     *       form 13 -> COMMENT ON COLUMN audit.logs.name IS NULL
     */
    public const int CURRENT = 13;

    public function __construct(public int $version) {}

    public static function current(): self
    {
        return new self(self::CURRENT);
    }

    /** Whether this version is one this build knows how to read — an unknown version is undetermined, never guessed. */
    public function isKnown(): bool
    {
        return $this->version >= 1 && $this->version <= self::CURRENT;
    }

    public function equals(self $other): bool
    {
        return $this->version === $other->version;
    }
}
