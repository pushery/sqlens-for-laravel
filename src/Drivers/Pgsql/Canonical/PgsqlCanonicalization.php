<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Canonical;

use Pushery\SQLens\Canonical\Classification\SignatureElement;
use Pushery\SQLens\Canonical\Classification\StatementClassificationProfile;
use Pushery\SQLens\Canonical\Classification\StatementSignature;
use Pushery\SQLens\Canonical\StatementKind;
use Pushery\SQLens\Canonical\TargetRole;
use Pushery\SQLens\Canonical\TransactionMarkers;
use Pushery\SQLens\Contracts\CanonicalizationStage;
use Pushery\SQLens\Contracts\DeclaresReservedWords;
use Pushery\SQLens\Contracts\DriverCanonicalization;
use Pushery\SQLens\Subjects\SchemaObjectType;

/**
 * PostgreSQL's canonicalization quirks — a thin shell over the data the generic
 * normalization stages read. Nothing here imports the MySQL namespace; the two
 * drivers never know about each other.
 */
final class PgsqlCanonicalization implements DeclaresReservedWords, DriverCanonicalization
{
    public function quotingCharacter(): string
    {
        return '"';
    }

    public function foldsUnquotedIdentifiersToLowerCase(): bool
    {
        return true;
    }

    /**
     * The words of {@see keywords()} that PostgreSQL accepts as an unquoted table, column, index or
     * constraint name, upper case.
     *
     * Read from the server rather than from memory: `pg_get_keywords()` on PostgreSQL 18.4 files each
     * word under a category, and a name may be any word outside the two reserved ones (`R`, and `T`,
     * which may name a function or a type and nothing else). Twelve words of the list are no
     * keyword to the server at all, `DATE` and `UUID` among them. `IF` and `EXISTS` are left out
     * although the server would accept them: they are modifiers here as well, and a column of that
     * name is less likely than a modifier read as one.
     *
     * @var list<string>
     */
    private const array UNRESERVED_NAMES = [
        // pg_get_keywords() category U: not reserved.
        'ACTION', 'ADD', 'ALTER', 'ALWAYS', 'BY', 'CASCADE', 'CLUSTER', 'COMMENT', 'DELETE', 'DOUBLE',
        'DROP', 'GENERATED', 'IDENTITY', 'INDEX', 'INSERT', 'KEY', 'NO', 'OPTION', 'PRIVILEGES',
        'REFRESH', 'REINDEX', 'RENAME', 'RESET', 'RESTRICT', 'REVOKE', 'SCHEMA', 'SET', 'STORED', 'TEXT',
        'TRUNCATE', 'TYPE', 'UPDATE', 'VACUUM', 'VALID', 'VALIDATE', 'VIRTUAL', 'WITHOUT', 'ZONE',
        // Category C: not reserved, though no function or type may carry the name.
        'BETWEEN', 'BIGINT', 'BOOLEAN', 'CHAR', 'DECIMAL', 'FLOAT', 'INTEGER', 'JSON', 'PRECISION',
        'REAL', 'SMALLINT', 'TIME', 'TIMESTAMP', 'VALUES', 'VARCHAR',
        // No keyword to the server.
        'BIGSERIAL', 'BYTEA', 'DATE', 'GEOGRAPHY', 'GEOMETRY', 'INET', 'JSONB', 'MACADDR', 'TSVECTOR',
        'USAGE', 'UUID', 'VECTOR',
    ];

    /**
     * The relations of `pg_catalog`, lower case. An unqualified name reaches them before any schema of
     * the search path, because the server searches `pg_catalog` first unless the path names it later.
     *
     * Read from the server rather than from memory, as {@see self::UNRESERVED_NAMES} is: every table and
     * view of `pg_catalog` on PostgreSQL 18.0. An older server holds a subset. A relation a later version
     * adds is missing until it is added here, and a read of it is judged as a read of data, the way
     * every read was judged before this list existed.
     *
     * @var list<string>
     */
    private const array CATALOG_RELATIONS = [
        // The system catalogs: relkind r.
        'pg_aggregate', 'pg_am', 'pg_amop', 'pg_amproc', 'pg_attrdef', 'pg_attribute', 'pg_auth_members',
        'pg_authid', 'pg_cast', 'pg_class', 'pg_collation', 'pg_constraint', 'pg_conversion', 'pg_database',
        'pg_db_role_setting', 'pg_default_acl', 'pg_depend', 'pg_description', 'pg_enum',
        'pg_event_trigger', 'pg_extension', 'pg_foreign_data_wrapper', 'pg_foreign_server',
        'pg_foreign_table', 'pg_index', 'pg_inherits', 'pg_init_privs', 'pg_language', 'pg_largeobject',
        'pg_largeobject_metadata', 'pg_namespace', 'pg_opclass', 'pg_operator', 'pg_opfamily',
        'pg_parameter_acl', 'pg_partitioned_table', 'pg_policy', 'pg_proc', 'pg_publication',
        'pg_publication_namespace', 'pg_publication_rel', 'pg_range', 'pg_replication_origin', 'pg_rewrite',
        'pg_seclabel', 'pg_sequence', 'pg_shdepend', 'pg_shdescription', 'pg_shseclabel', 'pg_statistic',
        'pg_statistic_ext', 'pg_statistic_ext_data', 'pg_subscription', 'pg_subscription_rel',
        'pg_tablespace', 'pg_transform', 'pg_trigger', 'pg_ts_config', 'pg_ts_config_map', 'pg_ts_dict',
        'pg_ts_parser', 'pg_ts_template', 'pg_type', 'pg_user_mapping',
        // The system views: relkind v.
        'pg_aios', 'pg_available_extension_versions', 'pg_available_extensions',
        'pg_backend_memory_contexts', 'pg_config', 'pg_cursors', 'pg_file_settings', 'pg_group',
        'pg_hba_file_rules', 'pg_ident_file_mappings', 'pg_indexes', 'pg_locks', 'pg_matviews',
        'pg_policies', 'pg_prepared_statements', 'pg_prepared_xacts', 'pg_publication_tables',
        'pg_replication_origin_status', 'pg_replication_slots', 'pg_roles', 'pg_rules', 'pg_seclabels',
        'pg_sequences', 'pg_settings', 'pg_shadow', 'pg_shmem_allocations', 'pg_shmem_allocations_numa',
        'pg_stat_activity', 'pg_stat_all_indexes', 'pg_stat_all_tables', 'pg_stat_archiver',
        'pg_stat_bgwriter', 'pg_stat_checkpointer', 'pg_stat_database', 'pg_stat_database_conflicts',
        'pg_stat_gssapi', 'pg_stat_io', 'pg_stat_progress_analyze', 'pg_stat_progress_basebackup',
        'pg_stat_progress_cluster', 'pg_stat_progress_copy', 'pg_stat_progress_create_index',
        'pg_stat_progress_vacuum', 'pg_stat_recovery_prefetch', 'pg_stat_replication',
        'pg_stat_replication_slots', 'pg_stat_slru', 'pg_stat_ssl', 'pg_stat_subscription',
        'pg_stat_subscription_stats', 'pg_stat_sys_indexes', 'pg_stat_sys_tables', 'pg_stat_user_functions',
        'pg_stat_user_indexes', 'pg_stat_user_tables', 'pg_stat_wal', 'pg_stat_wal_receiver',
        'pg_stat_xact_all_tables', 'pg_stat_xact_sys_tables', 'pg_stat_xact_user_functions',
        'pg_stat_xact_user_tables', 'pg_statio_all_indexes', 'pg_statio_all_sequences',
        'pg_statio_all_tables', 'pg_statio_sys_indexes', 'pg_statio_sys_sequences', 'pg_statio_sys_tables',
        'pg_statio_user_indexes', 'pg_statio_user_sequences', 'pg_statio_user_tables', 'pg_stats',
        'pg_stats_ext', 'pg_stats_ext_exprs', 'pg_tables', 'pg_timezone_abbrevs', 'pg_timezone_names',
        'pg_user', 'pg_user_mappings', 'pg_views', 'pg_wait_events',
    ];

    /**
     * The keywords that END a column's type and begin its modifiers.
     *
     * PostgreSQL's list, and it cannot be shared with MySQL's: `CHARACTER VARYING` is a TYPE here
     * while `CHARACTER SET` is a modifier there. The same first word, opposite meanings, and only
     * an engine's own list separates them.
     *
     * Everything a type is made of stays OUT deliberately — `WITHOUT TIME ZONE`, `WITH TIME ZONE`,
     * `PRECISION` — so `timestamp without time zone` arrives whole rather than truncated at its
     * second word.
     *
     * @var list<string>
     */
    private const array COLUMN_TYPE_TERMINATORS = [
        'NOT', 'NULL', 'DEFAULT', 'PRIMARY', 'UNIQUE', 'REFERENCES', 'CHECK', 'CONSTRAINT',
        'COLLATE', 'IDENTITY', 'COMMENT', 'GENERATED',
    ];

    /**
     * The words PostgreSQL refuses as an unquoted table, column, index or constraint name, upper case.
     *
     * Read from the server rather than from memory: `pg_get_keywords()` on PostgreSQL 18, the two
     * categories a bare name may not carry, `R` (reserved) and `T` (may name a function or a type
     * and nothing else). A name from this list is quoted in the canonical form, so that it parses
     * where a suggestion writes it, `CREATE INDEX … ON "group"` rather than `ON group`.
     *
     * @var list<string>
     */
    private const array RESERVED_WORDS = [
        'ALL', 'ANALYSE', 'ANALYZE', 'AND', 'ANY', 'ARRAY', 'AS', 'ASC', 'ASYMMETRIC', 'AUTHORIZATION',
        'BINARY', 'BOTH', 'CASE', 'CAST', 'CHECK', 'COLLATE', 'COLLATION', 'COLUMN', 'CONCURRENTLY',
        'CONSTRAINT', 'CREATE', 'CROSS', 'CURRENT_CATALOG', 'CURRENT_DATE', 'CURRENT_ROLE',
        'CURRENT_SCHEMA', 'CURRENT_TIME', 'CURRENT_TIMESTAMP', 'CURRENT_USER', 'DEFAULT', 'DEFERRABLE',
        'DESC', 'DISTINCT', 'DO', 'ELSE', 'END', 'EXCEPT', 'FALSE', 'FETCH', 'FOR', 'FOREIGN',
        'FREEZE', 'FROM', 'FULL', 'GRANT', 'GROUP', 'HAVING', 'ILIKE', 'IN', 'INITIALLY', 'INNER',
        'INTERSECT', 'INTO', 'IS', 'ISNULL', 'JOIN', 'LATERAL', 'LEADING', 'LEFT', 'LIKE', 'LIMIT',
        'LOCALTIME', 'LOCALTIMESTAMP', 'NATURAL', 'NOT', 'NOTNULL', 'NULL', 'OFFSET', 'ON', 'ONLY',
        'OR', 'ORDER', 'OUTER', 'OVERLAPS', 'PLACING', 'PRIMARY', 'REFERENCES', 'RETURNING', 'RIGHT',
        'SELECT', 'SESSION_USER', 'SIMILAR', 'SOME', 'SYMMETRIC', 'SYSTEM_USER', 'TABLE',
        'TABLESAMPLE', 'THEN', 'TO', 'TRAILING', 'TRUE', 'UNION', 'UNIQUE', 'USER', 'USING',
        'VARIADIC', 'VERBOSE', 'WHEN', 'WHERE', 'WINDOW', 'WITH',
    ];

    /** @return list<string> */
    public function reservedWords(): array
    {
        return self::RESERVED_WORDS;
    }

    /** @return list<string> */
    public function keywords(): array
    {
        return [
            // Structural keywords — the shape of the statement.
            'ADD', 'ALTER', 'AS', 'CASCADE', 'CHECK', 'COLUMN', 'CONCURRENTLY', 'CONSTRAINT',
            'CREATE', 'DEFAULT', 'DELETE', 'DROP', 'EXISTS', 'FOREIGN', 'FROM', 'IF', 'IN', 'INDEX',
            'INSERT', 'INTO', 'KEY', 'NOT', 'NULL', 'ON', 'ONLY', 'PRIMARY', 'REFERENCES', 'RENAME',
            'SCHEMA', 'SELECT', 'SET', 'TABLE', 'TO', 'TRUNCATE', 'TYPE', 'UNIQUE', 'UPDATE', 'USING', 'VALID',
            'VALIDATE', 'VALUES', 'WHERE',

            // The referential actions and the collation clause. `CASCADE` was already here, its
            // three siblings were not — so `ON DELETE CASCADE` folded while `ON DELETE RESTRICT`
            // did not, which is one statement shape canonicalizing two ways depending on which
            // action a migration happens to use.
            'ACTION', 'COLLATE', 'NO', 'RESTRICT',

            // The QUERY vocabulary — the same hole as on MySQL, and for the same reason: the
            // keyword guard's corpus is generated from the SCHEMA builder, so no data statement
            // ever reached it. `where "id" between 1 and 1000` folded neither word, so a builder
            // statement and the identical hand-written one produced two canonical forms and two
            // fingerprints.
            'AND', 'ASC', 'BETWEEN', 'BY', 'DESC', 'INNER', 'JOIN', 'LEFT', 'LIMIT', 'OFFSET',
            'OR', 'ORDER', 'RIGHT',

            // Found by the corpus guard rather than by a rule tripping over them: `bigserial` is
            // what `$table->id()` emits, `identity` rides in every `->change()`, and a column
            // comment is a whole statement shape that folded nothing at all.
            'BIGSERIAL', 'COMMENT', 'IDENTITY', 'IS',

            // The GENERATED-column vocabulary, and it slipped through for the reason this file has
            // already recorded twice: the keyword guard's corpus is generated from the SCHEMA
            // builder, and `GENERATED ALWAYS AS IDENTITY` is written by hand or through `->change()`
            // rather than by the builder's ordinary path. So no corpus statement ever carried these
            // words, and `generated always as identity` folded only its `AS` — one statement, two
            // canonical forms, two fingerprints, and a baseline entry that stops matching when
            // somebody reformats a migration.
            //
            // Measured before and after rather than reasoned: with these absent, the same DDL in two
            // casings produced two different canonical strings.
            'ALWAYS', 'GENERATED', 'STORED', 'VIRTUAL',

            // TYPE names and the words that ride with them. Without these, `varchar(100)` and
            // `VARCHAR(100)` canonicalize differently — one statement, two fingerprints — and a
            // baseline entry stops matching the moment someone reformats a migration. Measured from
            // what Laravel's PostgreSQL grammar actually emits, not recalled.
            //
            // Safe by construction: this stage runs after identifier normalization, so a column
            // named `text` is already quoted and a BARE word is unambiguously the keyword.
            'BIGINT', 'BOOLEAN', 'BYTEA', 'CHAR', 'DATE', 'DECIMAL', 'DOUBLE', 'FLOAT', 'GEOGRAPHY',
            'GEOMETRY', 'INET', 'INTEGER', 'JSON', 'JSONB', 'MACADDR', 'PRECISION', 'REAL',
            'SMALLINT', 'TEXT', 'TIME', 'TIMESTAMP', 'TSVECTOR', 'UUID', 'VARCHAR', 'VECTOR',
            'WITH', 'WITHOUT', 'ZONE',

            // The PRIVILEGE vocabulary, and `GRANT`/`REVOKE` are the two that had to be here for
            // the statement to be canonicalizable at all — not merely to fold nicely.
            //
            // The classifier's fallback refuses a statement whose LEAD token is not a keyword, and
            // a word absent from this list tokenizes as an identifier. So `GRANT SELECT ON orders
            // TO PUBLIC` came back `unrecognized_statement_form`, the capture layer built no
            // subject for it, and every migration-security rule over a grant was unreachable in a
            // real run while green in every test it had. Two lists had to agree and only one was
            // edited; this comment sits on the half that is easy to forget.
            //
            // The rest of the vocabulary rides along for determinism rather than reachability:
            // without them `GRANT ALL PRIVILEGES` and `grant all privileges` canonicalize to two
            // different strings, which is two fingerprints for one statement and a baseline entry
            // that stops matching when somebody reformats a migration.
            //
            // The list is deliberately short of `PUBLIC`, and that is measured rather than cautious:
            // adding it turned `SELECT * FROM public.users` into `SELECT * FROM "public".users`,
            // because `public` is PostgreSQL's default schema and appears in ordinary identifiers
            // everywhere. A grant needs only its LEAD token to be a keyword, so PUBLIC buys nothing
            // and costs the whole schema vocabulary. `FUNCTION`, `LANGUAGE` and `SECURITY` are out
            // for the same reason: each one moved a canonical form that a characterization test
            // had pinned, and none of them is needed for a statement to be recognized.
            'GRANT', 'REVOKE', 'PRIVILEGES', 'OPTION', 'USAGE', 'ALL',

            // `ANALYZE` leads a statement the lead fallback reads as `Unknown`, and the classifier
            // refuses a statement whose lead is not a keyword. PostgreSQL reserves the word, so a
            // name spelled with it was quoted already and keeps its quotes.
            'ANALYZE',

            // `VACUUM` leads a statement the signatures below read, and `FULL` is the word that
            // separates the rewrite from the plain form. PostgreSQL reserves `FULL`, so a name
            // spelled with it keeps its quotes; it does not reserve `VACUUM`, which is why that
            // word is in UNRESERVED_NAMES and a table called `vacuum` stays a table.
            'VACUUM', 'FULL',

            // `CLUSTER`, `REINDEX` and `REFRESH` lead statements the signatures below read, and
            // `VERBOSE` is the option two of them write between the lead and the name. PostgreSQL
            // reserves none of the three leads, so they are in UNRESERVED_NAMES as well; it keeps
            // `VERBOSE` for function and type names, so a table spelled with it keeps its quotes.
            // `MATERIALIZED` and `VIEW` stay out: a `CREATE MATERIALIZED VIEW` keeps the canonical
            // form it had, and the refresh signatures read the two words as names.
            'CLUSTER', 'REINDEX', 'REFRESH', 'VERBOSE',

            // `RESET` leads a statement the lead fallback reads as a session setting, as it reads a
            // `SET`. PostgreSQL does not reserve the word, so it is in UNRESERVED_NAMES as well and
            // a table called `reset` stays a table.
            'RESET',

            // `DO` leads an anonymous code block, which the lead fallback reads as `Unknown`. The
            // body is a dollar-quoted string no stage reads, so the word is the only part of the
            // block that folds. PostgreSQL reserves it, so a name spelled with it was quoted already
            // and keeps its quotes; where it is syntax inside another statement, as in `ON CONFLICT
            // DO NOTHING`, it is spelled in upper case now.
            'DO',
        ];
    }

    /** @return list<string> */
    public function stringLiteralDelimiters(): array
    {
        return ["'"];
    }

    /** @return list<string> */
    public function commentSyntaxes(): array
    {
        return ['--', '/*'];
    }

    public function supportsDdlTransactions(): bool
    {
        return true;
    }

    public function supportsDollarQuotedStrings(): bool
    {
        return true;
    }

    public function supportsDelimiterRedefinition(): bool
    {
        return false;
    }

    public function usesBackslashStringEscapes(): bool
    {
        return false;
    }

    public function nestsBlockComments(): bool
    {
        return true;
    }

    /**
     * `psql` reads a line that starts with a backslash itself — `\i other.sql`,
     * `\set ON_ERROR_STOP on` — and the server never receives it. Declared here
     * so the splitter can end such a line at the newline instead of hunting for
     * a semicolon it will not find.
     */
    public function clientDirectivePrefix(): string
    {
        return '\\';
    }

    /** @return list<CanonicalizationStage> */
    public function stages(): array
    {
        return [];
    }

    public function transactionMarkers(): TransactionMarkers
    {
        return new TransactionMarkers(
            openers: ['BEGIN', 'START'],
            closers: ['COMMIT', 'ROLLBACK', 'END'],
        );
    }

    public function statementClassification(): StatementClassificationProfile
    {
        $table = SchemaObjectType::Table;
        $index = SchemaObjectType::Index;
        $constraint = SchemaObjectType::Constraint;
        $column = SchemaObjectType::Column;
        $schema = SchemaObjectType::Schema;
        $materializedView = SchemaObjectType::MaterializedView;

        return new StatementClassificationProfile(
            signatures: [
                // CREATE [UNIQUE] INDEX [CONCURRENTLY] <i> ON <t> (<c>, …) — and nothing after it.
                //
                // Tried before the column-less variant below, which stays as the fallback: a shape
                // whose list cannot be read still classifies as an index rather than falling
                // through to unknown, it carries no columns. Degrading to "no columns" is
                // safe for every reader — a rule asking about coverage sees nothing it can conclude
                // from and says nothing.
                //
                // The signature ENDS at the closing parenthesis, which is what keeps the plain
                // b-tree index apart from every qualified form that reads exactly like it: a
                // PARTIAL index (`… (a) WHERE …`) and one carrying an INCLUDE payload both have a
                // plain leading list, and a partial index covers no foreign-key lookup at all —
                // the catalog reading excludes it by predicate, so this reading has to exclude it
                // too, or the two halves of a rule disagree about what "covered" means. An index
                // named with an explicit method (`… USING gin (…)`) never reaches the list: USING
                // is a keyword, so the run finds no identifier and this signature declines.
                new StatementSignature(StatementKind::CreateIndex, [
                    SignatureElement::keyword('CREATE'), SignatureElement::optionalModifiers(),
                    SignatureElement::keyword('INDEX'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($index),
                    SignatureElement::keyword('ON'), SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::columnList(), SignatureElement::endOfStatement(),
                ]),
                // CREATE [UNIQUE] INDEX [CONCURRENTLY] <i> ON [ONLY] <t>
                new StatementSignature(StatementKind::CreateIndex, [
                    SignatureElement::keyword('CREATE'), SignatureElement::optionalModifiers(),
                    SignatureElement::keyword('INDEX'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($index),
                    SignatureElement::keyword('ON'), SignatureElement::optionalModifiers(), SignatureElement::target($table),
                ]),
                // CREATE TABLE [IF NOT EXISTS] <t> (<column definitions>)
                //
                // The body is read where it is written. Before this element the column list a
                // migration creates never reached the digest, so every rule whose judgment needs a
                // column TYPE was structurally audit-only — the catalog reports it once the table
                // already stands, and the migration that introduces it is the cheapest moment to
                // fix it. The element declines as a whole rather than answering partially; a
                // `CREATE TABLE … AS SELECT` names no body and carries none.
                new StatementSignature(StatementKind::CreateTable, [
                    SignatureElement::keyword('CREATE'), SignatureElement::optionalModifiers(),
                    SignatureElement::keyword('TABLE'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($table),
                    SignatureElement::columnDefinitions(self::COLUMN_TYPE_TERMINATORS),
                ]),
                // DROP INDEX [CONCURRENTLY] [IF EXISTS] <i>
                new StatementSignature(StatementKind::DropIndex, [
                    SignatureElement::keyword('DROP'), SignatureElement::keyword('INDEX'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($index),
                ]),
                // DROP TABLE [IF EXISTS] <t> [, <t> …]
                //
                // Every name in the list is a target. Read as one, `DROP TABLE a, b` was a drop of
                // `a` alone, and `b` fell out of every rule that asks what a statement destroys.
                new StatementSignature(StatementKind::DropTable, [
                    SignatureElement::keyword('DROP'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::targetList($table),
                ]),
                // DROP SCHEMA [IF EXISTS] <s> [CASCADE | RESTRICT]
                //
                // Above the DROP TABLE arm only for readability — the two cannot collide, because
                // the second keyword decides. CASCADE and RESTRICT are trailing tokens and are not
                // matched here; the RULE reads them off the canonical SQL, because they change what
                // the statement reaches rather than what it targets.
                new StatementSignature(StatementKind::DropSchema, [
                    SignatureElement::keyword('DROP'), SignatureElement::keyword('SCHEMA'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($schema),
                ]),
                // TRUNCATE TABLE <t> [, <t> …]  /  TRUNCATE <t> [, <t> …]
                new StatementSignature(StatementKind::TruncateTable, [
                    SignatureElement::keyword('TRUNCATE'), SignatureElement::keyword('TABLE'),
                    SignatureElement::targetList($table),
                ]),
                new StatementSignature(StatementKind::TruncateTable, [
                    SignatureElement::keyword('TRUNCATE'), SignatureElement::targetList($table),
                ]),
                // ALTER TABLE [ONLY] <t> ADD CONSTRAINT <k> FOREIGN KEY (<c>, …) REFERENCES <t2>
                //
                // The REFERENCING columns, which is the side a coverage question is about. The
                // keyword REFERENCES ends the run, so the referenced table's own column list is
                // never swept in — two lists on one statement would be indistinguishable
                // afterwards, and the wrong one would answer the question.
                new StatementSignature(StatementKind::AddConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                    SignatureElement::seekKeyword('KEY'), SignatureElement::columnList(),
                    SignatureElement::seekKeyword('REFERENCES'), SignatureElement::target($table, TargetRole::Referenced),
                ]),
                // ALTER TABLE [ONLY] <t> ADD CONSTRAINT <k> … REFERENCES <t2>
                new StatementSignature(StatementKind::AddConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                    SignatureElement::seekKeyword('REFERENCES'), SignatureElement::target($table, TargetRole::Referenced),
                ]),
                // ---------------------------------------------------------------------------
                // The two constraints PostgreSQL IMPLEMENTS WITH AN INDEX, with their columns.
                //
                // `ADD CONSTRAINT <k> UNIQUE (…)` and `ADD [CONSTRAINT <k>] PRIMARY KEY (…)` each
                // build a b-tree index over exactly the columns they name — which is why the
                // columns have to travel. Without them the everyday pivot table reads as
                // unindexed: `$table->unique(['team_id', 'user_id'])` is the framework's own
                // idiom, it covers the foreign key on `team_id`, and a coverage rule that could
                // not see it reported the correct migration and then recommended an index the
                // audit suite calls redundant. The KIND is unchanged from what these shapes
                // already classified as (a named constraint is `AddConstraint`, a bare
                // `ADD PRIMARY KEY` is `AlterTable`), so nothing that dispatches on kind moves.
                //
                // Only the plain form is read: `UNIQUE NULLS NOT DISTINCT (…)` and a deferrable
                // or `USING INDEX` variant carry words between the keyword and the list, so the
                // list element declines and the statement falls through to the bare form below,
                // carrying no columns.
                // ---------------------------------------------------------------------------
                // ALTER TABLE [ONLY] <t> ADD CONSTRAINT <k> UNIQUE (<c>, …)
                new StatementSignature(StatementKind::AddConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                    SignatureElement::keyword('UNIQUE'), SignatureElement::columnList(),
                ]),
                // ALTER TABLE [ONLY] <t> ADD CONSTRAINT <k> PRIMARY KEY (<c>, …)
                new StatementSignature(StatementKind::AddConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                    SignatureElement::keyword('PRIMARY'), SignatureElement::keyword('KEY'),
                    SignatureElement::columnList(),
                ]),
                // ALTER TABLE [ONLY] <t> ADD CONSTRAINT <k>
                new StatementSignature(StatementKind::AddConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                ]),
                // ALTER TABLE [ONLY] <t> VALIDATE CONSTRAINT <k>
                //
                // The KIND stays `AlterTable`, exactly as the UNIQUE/PRIMARY KEY shapes above keep
                // theirs: nothing that dispatches on kind moves, and a statement that was
                // `alter_table` yesterday is still `alter_table` today. What this signature adds is
                // the CONSTRAINT it names, which the bare fallback drops -- and without that name a
                // reader of the pending set can see that some constraint is being validated but not
                // which one.
                //
                // It is the one shape that yields `alter_table` WITH a constraint target: `ADD` and
                // `DROP CONSTRAINT` each carry their own kind. A later signature that broke that
                // would need to say so here.
                new StatementSignature(StatementKind::AlterTable, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('VALIDATE'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::target($constraint),
                ]),
                // ALTER TABLE [ONLY] <t> DROP CONSTRAINT [IF EXISTS] <k>
                new StatementSignature(StatementKind::DropConstraint, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('DROP'), SignatureElement::keyword('CONSTRAINT'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($constraint),
                ]),
                // ALTER TABLE [ONLY] <t> ADD COLUMN [IF NOT EXISTS] <c>
                //
                // Mirrors the DROP COLUMN signature below it: MySQL's grammar names this statement
                // `AddColumn`, and without this signature PostgreSQL would let it fall through to the
                // bare `AlterTable` fallback — the two engines would disagree about what the same
                // statement is, and every reader keyed on the kind would inherit that disagreement.
                //
                // With it, PostgreSQL does not produce `AlterTable` here, so a reader that has to
                // see this statement names `AddColumn` as well. A reader whose own text match —
                // `ALTER COLUMN … TYPE`, `ALTER COLUMN … SET NOT NULL`, `ADD (CONSTRAINT|PRIMARY
                // KEY|UNIQUE)`, or a scan for constraint targets — cannot match an `ADD COLUMN` under
                // either kind, and is unaffected.
                new StatementSignature(StatementKind::AddColumn, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('COLUMN'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($column),
                    // The type the column is added AS. Directly after the target, which is what
                    // pairs the two — see SignatureElementKind::TrailingColumnType.
                    SignatureElement::trailingColumnType(self::COLUMN_TYPE_TERMINATORS),
                ]),
                // ALTER TABLE [ONLY] <t> DROP COLUMN [IF EXISTS] <c>
                new StatementSignature(StatementKind::DropColumn, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('DROP'), SignatureElement::keyword('COLUMN'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($column),
                ]),
                // ALTER TABLE [ONLY] <t> RENAME …
                new StatementSignature(StatementKind::Rename, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('RENAME'),
                ]),
                // ALTER TABLE [ONLY] <t> ADD PRIMARY KEY (<c>, …)  /  ADD UNIQUE (<c>, …)
                //
                // The UNNAMED forms of the two index-backed constraints — `$table->primary([…])`
                // compiles to the first of them, with no CONSTRAINT keyword anywhere, which is
                // why it never matched a constraint signature and why the 1:1 and pivot shapes
                // read as unindexed. The kind stays `AlterTable`, the one they already carried.
                new StatementSignature(StatementKind::AlterTable, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('PRIMARY'),
                    SignatureElement::keyword('KEY'), SignatureElement::columnList(),
                ]),
                new StatementSignature(StatementKind::AlterTable, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                    SignatureElement::keyword('ADD'), SignatureElement::keyword('UNIQUE'),
                    SignatureElement::columnList(),
                ]),
                // ALTER TABLE [ONLY] <t> … (any other alter)
                new StatementSignature(StatementKind::AlterTable, [
                    SignatureElement::keyword('ALTER'), SignatureElement::keyword('TABLE'),
                    SignatureElement::optionalModifiers(), SignatureElement::target($table),
                ]),
                // INSERT INTO <t> …
                new StatementSignature(StatementKind::Dml, [
                    SignatureElement::keyword('INSERT'), SignatureElement::keyword('INTO'),
                    SignatureElement::target($table),
                ]),
                // UPDATE <t> SET <c> = …, <c> = … — the assignment targets, in order.
                //
                // Before the plain `UPDATE <t>` signature below, because signatures are tried in
                // order and the plain one matches everything this one does. It captures the columns
                // the statement writes, which is what a debt rule asking "was this new column
                // back-filled" needs; the columns it reads sit inside expressions and stay there.
                //
                // A clause this element cannot read whole — `SET a = (SELECT …), b = 2` — declines
                // and falls through to the plain signature, so the statement still classifies as
                // `Dml` and carries no columns. Every reader turns that into "I cannot
                // conclude", never into a wrong conclusion.
                new StatementSignature(StatementKind::Dml, [
                    SignatureElement::keyword('UPDATE'), SignatureElement::target($table),
                    SignatureElement::keyword('SET'),
                    // PostgreSQL ends an UPDATE's SET clause with one of these three.
                    SignatureElement::backfillTargets(['FROM', 'WHERE', 'RETURNING']),
                ]),
                // UPDATE <t> …
                new StatementSignature(StatementKind::Dml, [
                    SignatureElement::keyword('UPDATE'), SignatureElement::target($table),
                ]),
                // DELETE FROM <t> …
                new StatementSignature(StatementKind::Dml, [
                    SignatureElement::keyword('DELETE'), SignatureElement::keyword('FROM'),
                    SignatureElement::target($table),
                ]),
                // VACUUM FULL [ANALYZE] [<t>, …]
                //
                // The rewrite: `VACUUM FULL` writes the table into a new file under an ACCESS
                // EXCLUSIVE lock. Every statement that holds the word reaches this kind, because
                // the third signature matches FULL anywhere after the lead. The option list in
                // parentheses reads like the older spelling, since the classifier skips symbols:
                // `VACUUM (FULL, ANALYZE) orders` and `VACUUM FULL ANALYZE orders` are one stream.
                //
                // The first two read the tables and end at the end of the statement, so an option
                // never lends its name to a target: `VACUUM (FULL, SKIP_LOCKED) orders` falls
                // through to the third, which reports the rewrite without naming the table. A value
                // the list spells as a reserved word, `VACUUM (FULL, ANALYZE ON)`, stops the second
                // with a name it cannot resolve, and the statement stays undetermined.
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('VACUUM'), SignatureElement::keyword('FULL'),
                    SignatureElement::optionalModifiers(), SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('VACUUM'), SignatureElement::keyword('FULL'),
                    SignatureElement::optionalModifiers(), SignatureElement::targetList($table),
                    SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('VACUUM'), SignatureElement::seekKeyword('FULL'),
                ]),
                // VACUUM [ANALYZE] [<t>, …]
                //
                // The plain form, after every FULL shape: it marks dead rows for reuse under a SHARE
                // UPDATE EXCLUSIVE lock that blocks no reader and no writer, and it is `Unknown`, as
                // `ANALYZE` is. Only these two spellings. A list with any other option does not end
                // where they expect, finds no signature and stays undetermined, because a statement
                // read in part is not read as harmless.
                new StatementSignature(StatementKind::Unknown, [
                    SignatureElement::keyword('VACUUM'), SignatureElement::optionalModifiers(),
                    SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::Unknown, [
                    SignatureElement::keyword('VACUUM'), SignatureElement::optionalModifiers(),
                    SignatureElement::targetList($table), SignatureElement::endOfStatement(),
                ]),
                // CLUSTER [VERBOSE] <t> [USING <i>], and the older CLUSTER <i> ON <t>
                //
                // A rewrite like `VACUUM FULL`: the table is written into a new file in the index's
                // order under an ACCESS EXCLUSIVE lock. The index is skipped rather than read as a
                // target, because the lock that matters is the table's. A `CLUSTER` without a table
                // re-clusters every table clustered before, which no target here can name and which
                // PostgreSQL refuses inside a transaction block: the first signature finds no name
                // and the statement stays undetermined.
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('CLUSTER'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($table), SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('CLUSTER'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($table), SignatureElement::keyword('USING'),
                    SignatureElement::skippedName(), SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::RebuildTable, [
                    SignatureElement::keyword('CLUSTER'), SignatureElement::optionalModifiers(),
                    SignatureElement::skippedName(), SignatureElement::keyword('ON'),
                    SignatureElement::target($table), SignatureElement::endOfStatement(),
                ]),
                // REINDEX [(<option>, …)] INDEX|TABLE [CONCURRENTLY] <name>
                //
                // Without CONCURRENTLY it holds SHARE on the table, so every write waits, and ACCESS
                // EXCLUSIVE on each index it rebuilds, so every read that would use one waits. The
                // options in parentheses read like modifiers, and CONCURRENTLY may stand among them.
                // `SCHEMA`, `DATABASE` and `SYSTEM` rebuild every index they reach, which PostgreSQL
                // refuses inside a transaction block and no target here can name: they find no
                // signature and stay undetermined, as does an option this list does not read.
                new StatementSignature(StatementKind::Reindex, [
                    SignatureElement::keyword('REINDEX'), SignatureElement::optionalModifiers(),
                    SignatureElement::keyword('INDEX'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($index), SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::Reindex, [
                    SignatureElement::keyword('REINDEX'), SignatureElement::optionalModifiers(),
                    SignatureElement::keyword('TABLE'), SignatureElement::optionalModifiers(),
                    SignatureElement::target($table), SignatureElement::endOfStatement(),
                ]),
                // REFRESH MATERIALIZED VIEW [CONCURRENTLY] <v> [WITH DATA]
                //
                // Without CONCURRENTLY it holds ACCESS EXCLUSIVE on the view, so every read of it
                // waits for the refresh query; with it, an EXCLUSIVE lock that lets reads through.
                // `MATERIALIZED` and `VIEW` are read as names, the only words PostgreSQL accepts
                // there. `WITH NO DATA` empties the view, so every later read fails rather than
                // waits: the `NO` stands where the end was expected, and the statement stays
                // undetermined.
                new StatementSignature(StatementKind::RefreshMaterializedView, [
                    SignatureElement::keyword('REFRESH'), SignatureElement::skippedName(),
                    SignatureElement::skippedName(), SignatureElement::optionalModifiers(),
                    SignatureElement::target($materializedView), SignatureElement::endOfStatement(),
                ]),
                new StatementSignature(StatementKind::RefreshMaterializedView, [
                    SignatureElement::keyword('REFRESH'), SignatureElement::skippedName(),
                    SignatureElement::skippedName(), SignatureElement::optionalModifiers(),
                    SignatureElement::target($materializedView), SignatureElement::keyword('WITH'),
                    SignatureElement::skippedName(), SignatureElement::endOfStatement(),
                ]),
            ],
            // `ANALYZE` is the option `VACUUM ANALYZE <t>` writes between the lead and the table.
            // `FULL` must never join it: the plain signatures would read past it. `VERBOSE` asks
            // `VACUUM`, `CLUSTER` and `REINDEX` for a report and changes nothing they do.
            modifiers: ['UNIQUE', 'CONCURRENTLY', 'IF', 'NOT', 'EXISTS', 'ONLY', 'ANALYZE', 'VERBOSE'],
            leadFallback: [
                'CREATE' => StatementKind::DdlOther,
                'ALTER' => StatementKind::DdlOther,
                'DROP' => StatementKind::DdlOther,
                'TRUNCATE' => StatementKind::DdlOther,
                'INSERT' => StatementKind::Dml,
                'UPDATE' => StatementKind::Dml,
                'DELETE' => StatementKind::Dml,
                'SELECT' => StatementKind::Unknown,
                // A session config command (SET lock_timeout, SET LOCAL statement_timeout).
                // It must be recognized, not refused — a migration that sets its own timeouts is
                // doing the right thing, and reporting it undetermined would refuse to lint the
                // very migrations the lock-hygiene rules ask for. It carries its own kind rather
                // than Unknown, because "recognized, changes nothing" and "not recognized, could
                // be anything" are opposite answers to a rule that must hedge over what it could
                // not read.
                'SET' => StatementKind::SessionSetting,
                // The other half of the same command: `RESET lock_timeout` puts one parameter back to
                // its default, and `RESET ALL` every parameter the session set. The timeout rules read
                // it as the bound taken away, never as one set.
                'RESET' => StatementKind::SessionSetting,

                // The privilege grammar. Measured, and the measurement is the reason these two
                // lines exist: without them `GRANT SELECT ON orders TO PUBLIC` was
                // UNRECOGNIZED_STATEMENT_FORM, so the capture layer never built a subject for it —
                // and every migration-security rule that judges a GRANT could not fire at all. Not
                // rarely. At all. The rules passed their own tests, which construct a subject
                // directly, and the whole family was silent in production.
                //
                // `DdlOther` rather than a kind of its own, and that is the consistent answer
                // rather than the convenient one: `ALTER DEFAULT PRIVILEGES … GRANT … TO …` already
                // classified as `DdlOther` through its `ALTER` lead. One privilege operation
                // written two ways would otherwise carry two kinds, and a rule dispatching on kind
                // would see half of it.
                //
                // REVOKE rides along for the same reason SET did: it is the other half of the same
                // grammar, it appears in the down() leg of every migration that grants, and leaving
                // it out would make a reversible migration uncheckable in one direction.
                'GRANT' => StatementKind::DdlOther,
                'REVOKE' => StatementKind::DdlOther,

                // `COMMENT ON COLUMN`/`COMMENT ON TABLE`, and it is not an exotic form: Laravel
                // appends one to every `->change()`. `compileComment()` fires on
                // `! is_null($column->comment) || $column->change`, so a plain
                // `$table->string('endpoint', 1024)->change()` emits `comment on column … is NULL`
                // beside its `alter table`. One unrecognized statement makes the whole migration
                // report CAP.L0.UNDETERMINED_CAPTURE, so this word decided whether a `->change()`
                // migration was checked at all — and `->change()` is the Laravel spelling for the
                // column rewrites and NOT NULL sets the lock-hygiene rules exist for. Measured in a
                // consumer over 56 files: 3 used `->change()`, 3 were uncanonicalizable, and the
                // intersection was 3 of 3.
                //
                // It is the hole the note on the MySQL twin's keyword list warns about — "two lists
                // have to agree for a statement form to work" — and here only the first was ever
                // edited. `COMMENT` and `IS` sit in the keyword list above under a note calling a
                // column comment "a whole statement shape that folded nothing at all"; that fixed
                // the FOLDING, so two spellings stopped producing two fingerprints, and left the
                // statement just as unrecognized. Folding a word and classifying a form are two
                // lists, and a fix to one reads exactly like a fix to both.
                //
                // `DdlOther` for the same reason GRANT takes it, and here the case is easier: a
                // comment writes a catalog description, changes no schema and no row, and takes
                // only a ShareUpdateExclusive lock — so no safety rule has anything to say about
                // it. Reaching it through the fallback rather than a signature also keeps its
                // target set empty, which is the honest shape: the statement that changed the
                // column is the `alter table` beside it, and that one carries the target.
                'COMMENT' => StatementKind::DdlOther,

                // `ANALYZE` refreshes the planner's statistics and changes no schema and no row, under
                // a SHARE UPDATE EXCLUSIVE lock that blocks no reader and no writer. It is `Unknown`,
                // as a `SELECT` is. Refused, it made the whole migration undetermined, so a migration
                // that analyzed a table after a backfill was never judged, a blocking `CREATE INDEX`
                // beside it included.
                //
                // `VACUUM` is deliberately absent, although its plain form is just as harmless.
                // `VACUUM FULL` rewrites the table under an ACCESS EXCLUSIVE lock, the lead word cannot
                // tell the two apart, and `Unknown` would pass the blocking one without a word. The
                // signatures read the statement instead, and one they cannot read stays undetermined.
                // `CLUSTER`, `REINDEX` and `REFRESH` stay out for the same reason: each has a form
                // that blocks and a lead word that does not say which.
                'ANALYZE' => StatementKind::Unknown,

                // `DO` runs an anonymous code block. Its body is a dollar-quoted string that no stage
                // reads, so the block is `Unknown`, as a `SELECT` that calls a function is: the
                // statement is recognized and names no target, and what the block does stays unread.
                // Refused, it made the whole migration undetermined, so a migration that pins the
                // search path of its functions in a block was never judged, and the
                // `#[DoBlockPrivilege]` it declares for the block was keyed to no statement. The
                // privilege check reads the block by its lead and asks for those declarations.
                'DO' => StatementKind::Unknown,
            ],
            unreservedNames: self::UNRESERVED_NAMES,
            catalogSchemas: ['pg_catalog', 'information_schema'],
            catalogRelations: self::CATALOG_RELATIONS,
        );
    }
}
