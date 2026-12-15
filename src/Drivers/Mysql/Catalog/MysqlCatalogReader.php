<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Mysql\Catalog;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\Canonical\CanonicalType;
use Pushery\SQLens\Catalog\Canonical\CatalogCanonicalizer;
use Pushery\SQLens\Catalog\Canonical\IdentifierFolding;
use Pushery\SQLens\Catalog\Canonical\ReferentialAction;
use Pushery\SQLens\Catalog\CatalogContext;
use Pushery\SQLens\Catalog\CatalogRequest;
use Pushery\SQLens\Catalog\CatalogSkip;
use Pushery\SQLens\Catalog\CatalogSnapshot;
use Pushery\SQLens\Catalog\Degradation\DatabaseErrorTranslator;
use Pushery\SQLens\Catalog\Degradation\PrivilegeProbe;
use Pushery\SQLens\Catalog\ReaderSession;
use Pushery\SQLens\Catalog\SchemaScope;
use Pushery\SQLens\Catalog\SkipReason;
use Pushery\SQLens\Catalog\TableMembers;
use Pushery\SQLens\Catalog\TablePrefix;
use Pushery\SQLens\Catalog\Understanding\IndexComprehension;
use Pushery\SQLens\Catalog\Usage\IndexUsageReading;
use Pushery\SQLens\Catalog\Usage\KeyCounter;
use Pushery\SQLens\Catalog\Usage\KeyCounterReading;
use Pushery\SQLens\Catalog\Usage\KeyCounterState;
use Pushery\SQLens\Contracts\CatalogPrivileges;
use Pushery\SQLens\Contracts\CatalogReader;
use Pushery\SQLens\Contracts\ReadsKeyCounters;
use Pushery\SQLens\Engine\ResolvedServerVersion;
use Pushery\SQLens\Findings\CompositeCredentialRedactor;
use Pushery\SQLens\Rules\ServerVersion;
use Pushery\SQLens\Subjects\SchemaObject;
use Pushery\SQLens\Subjects\SchemaObjectType;
use Pushery\SQLens\Subjects\SubjectContext;
use Throwable;

/**
 * Reads a live MySQL schema out of `information_schema`, into the same shape the PostgreSQL reader
 * produces — so one rule runs on both.
 *
 * ## Why `information_schema` here and `pg_catalog` there
 *
 * Not inconsistency. MySQL has no second, richer catalog to prefer: since 8.0 the
 * `information_schema` views are the data dictionary rather than a compatibility layer over one, and
 * they carry the things this package needs — `IS_VISIBLE` for an invisible index, `EXTRA` for a
 * generated column, `ENFORCED` for a check constraint. PostgreSQL is the engine where the standard
 * views throw away what matters, so each driver reads the source that answers.
 *
 * ## Three shapes measured here that the reader had to be built around
 *
 * - **`PRIMARY` is not a unique name.** Every table's primary key is called `PRIMARY`, so constraint
 *   identity is (table, name) and never the name alone. A reader keyed on the name would report one
 *   primary key for a database that has hundreds.
 * - **A view has no engine and no collation** — both come back NULL — so those attributes are
 *   absent on a view rather than stored as an empty string that later reads like a real value.
 * - **Index direction lives in `STATISTICS.COLLATION`**, as `A` or `D`. It is not a collation at
 *   all despite the column name, and a reader that skipped it would report a descending index as an
 *   ascending one.
 *
 * ## Extension filtering is a named non-case here
 *
 * `CatalogRequest::$includeExtensionObjects` and `$allowedExtensions` have no effect on this driver,
 * and that is a fact about MySQL rather than a gap in the reader. A MySQL plugin or component is
 * server code — it owns no catalog objects, and `information_schema` records no ownership edge that
 * could be filtered on. PostgreSQL's `pg_depend` has no counterpart. An empty filter class here
 * would be a decoration that reads like a working control; stating the non-case is what keeps the
 * two drivers honest about being differently shaped rather than differently complete.
 *
 * ## The scope filter is not an optimization
 *
 * Every query is bound to the requested schemas. On an instance with many databases,
 * `information_schema` without a filter is a full scan of the data dictionary — the audit would
 * become the load it was sent to look for, and it would read databases it was never asked about.
 */
final readonly class MysqlCatalogReader implements CatalogReader, ReadsKeyCounters
{
    /**
     * MySQL's own bookkeeping databases, never part of a reading.
     *
     * MySQL draws no schema/database distinction — a database is the schema — so the server's own
     * four are exactly the ones a project must never be judged on.
     */
    private const array SYSTEM_SCHEMAS = ['information_schema', 'mysql', 'performance_schema', 'sys'];

    /**
     * The column types whose literal default `SHOW CREATE TABLE` writes in quotes and PostgreSQL's
     * catalog returns in quotes: the character and the temporal types.
     */
    private const array QUOTED_LITERAL_TYPES = ['char', 'varchar', 'enum', 'set', 'date', 'time', 'datetime', 'timestamp'];

    /**
     * The context every object read here carries, stamped with the connection it was read from.
     *
     * Assigned rather than promoted so the instance is attached once, at construction, instead of
     * at each of the several places that build a SchemaObject — one of which would eventually be
     * added without it, and a finding that named no instance would look exactly like one whose
     * instance happened to be the driver name.
     */
    private SubjectContext $subjectContext;

    public function __construct(
        private ReaderSession $session,
        SubjectContext $subjectContext,
        private ?CatalogCanonicalizer $canonicalizer = null,
        private CatalogPrivileges $privileges = new MysqlCatalogPrivileges,
    ) {
        $this->subjectContext = $subjectContext->withConnection($session->instance());
    }

    /**
     * The object types this reader constructs — asserted here so a caller can read the scope.
     *
     * Ordered as the catalog is walked rather than alphabetically, because that is the order a reader
     * of {@see read()} meets them and a list that agrees with the code is one less thing to check.
     *
     * `information_schema` exposes EVENTS as well, and it is not read here, so `Event` does not
     * appear above — it needs an enum case that does not exist yet, and it brings the timestamp
     * noise that makes it its own piece of work rather than a line added below. TRIGGERS is read.
     *
     * @return non-empty-list<SchemaObjectType>
     */
    public function readableObjectTypes(): array
    {
        return [
            SchemaObjectType::Table,
            SchemaObjectType::View,
            SchemaObjectType::Column,
            SchemaObjectType::Index,
            SchemaObjectType::Constraint,
            SchemaObjectType::Collation,
            SchemaObjectType::Routine,
            SchemaObjectType::Trigger,
            SchemaObjectType::Event,
        ];
    }

    public function read(CatalogRequest $request): CatalogSnapshot
    {
        $startedAt = hrtime(true);

        return $this->session->read(function (Connection $reader) use ($request, $startedAt): CatalogSnapshot {
            // The folding rule is READ from the server rather than assumed. `lower_case_table_names`
            // has three values and a platform-dependent default; a reader that guessed would report
            // every table as renamed the first time it ran on another operating system.
            $canonicalizer = $this->canonicalizer ?? new CatalogCanonicalizer(
                IdentifierFolding::forLowerCaseTableNames((int) $this->scalar($reader, 'SELECT @@GLOBAL.lower_case_table_names AS v')),
            );

            $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
                ->apply([$this->scalar($reader, 'SELECT DATABASE() AS v')], $this->existingSchemas($reader));

            $context = CatalogContext::of(
                'mysql',
                $this->scalar($reader, 'SELECT VERSION() AS v'),
                $this->resolvedServerVersion($reader),
                $schemas,
                $request->tablePrefix,
            );

            // Asked before the reading, not inferred from it afterwards. MySQL FILTERS
            // information_schema by privilege without a word, so an under-privileged reading
            // succeeds and comes back empty — a clean, complete-looking audit of a database the
            // reader could not see. Nothing after the fact distinguishes that from a bare database.
            $skips = new PrivilegeProbe($this->privileges)->run($reader, $schemas);
            $objects = [];

            // A table created without a primary key on a server that generates one gets an invisible
            // key, and `show_gipk_in_create_table_and_information_schema = OFF` hides it from
            // information_schema: measured on MySQL 8.0.36, STATISTICS and TABLE_CONSTRAINTS then show
            // no row for such a table. A table without a visible key is then a question rather than an
            // answer, and every table read in such a session says so. A server without the variable
            // leaves a skip.
            $keyDisplay = DatabaseErrorTranslator::attemptBounded(
                fn (): array => $this->rows($reader, 'SELECT @@show_gipk_in_create_table_and_information_schema AS v', []),
                SchemaObjectType::Table,
                'show_gipk_in_create_table_and_information_schema',
                $this->session,
                $skips,
            );
            $keysHidden = $this->str($keyDisplay[0] ?? [], 'v') === '0';

            // Every reading below names its own time budget and its error as a skip, so a reading that
            // stops leaves the others to run, and the audit reports what it read instead of ending.
            foreach (DatabaseErrorTranslator::attemptBounded(fn (): array => $this->tables($reader, $schemas), SchemaObjectType::Table, 'tables', $this->session, $skips) as $row) {
                $isView = $this->str($row, 'table_type') === 'VIEW';
                $type = $isView ? SchemaObjectType::View : SchemaObjectType::Table;

                if (! $request->wants($type)) {
                    continue;
                }

                $objects[] = new SchemaObject(
                    $type,
                    $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name')),
                    $canonicalizer->name($this->str($row, 'schema')),
                    // A view has no engine and no collation — both come back NULL — so the keys are
                    // absent rather than empty, and a rule asking about the engine of a view gets
                    // "nothing here" instead of a value it would have to second-guess.
                    array_filter([
                        'engine' => $this->nullableStr($row, 'engine'),
                        'collation' => $canonicalizer->collation($this->nullableStr($row, 'collation')),
                        // JOINED from information_schema.COLLATIONS rather than sliced off the front
                        // of the collation name. The naming convention holds, but a rule that has to
                        // trust a convention is a rule that is wrong the day an engine breaks it —
                        // and `binary` already does not follow it.
                        'charset' => $canonicalizer->collation($this->nullableStr($row, 'charset')),
                        'row_format' => $this->nullableStr($row, 'row_format'),
                        'comment' => $this->tableComment($this->nullableStr($row, 'comment'), $isView),
                    ], static fn (?string $value): bool => $value !== null)
                    + ($keysHidden && ! $isView ? ['generated_primary_key_hidden' => true] : []),
                    $this->subjectContext,
                );
            }

            if ($request->wants(SchemaObjectType::Collation)) {
                foreach (DatabaseErrorTranslator::attemptBounded(fn (): array => $this->schemaDefaults($reader, $schemas, $canonicalizer), SchemaObjectType::Collation, 'schema defaults', $this->session, $skips) as $object) {
                    $objects[] = $object;
                }
            }

            foreach ([
                [SchemaObjectType::Column, $this->columns(...)],
                [SchemaObjectType::Index, $this->indexes(...)],
                [SchemaObjectType::Constraint, $this->constraints(...)],
            ] as [$type, $query]) {
                if (! $request->wants($type)) {
                    continue;
                }

                // A battery that fails becomes a named skip and the reading continues; the shared
                // helper is what keeps the two drivers from drifting apart on that.
                $read = DatabaseErrorTranslator::attemptBounded(
                    static fn (): array => $query($reader, $schemas, $canonicalizer),
                    $type,
                    $type->value.'s',
                    $this->session,
                    $skips,
                );

                foreach ($read as $object) {
                    $objects[] = $object;
                }
            }

            // Beside the battery rather than inside it, because this reading names what it could not
            // read: a routine whose body `information_schema` blanks becomes a skip of its own, and
            // the battery's uniform three-argument shape has no room to hand that back.
            if ($request->wants(SchemaObjectType::Routine)) {
                $read = DatabaseErrorTranslator::attemptBounded(
                    function () use ($reader, $schemas, $canonicalizer, &$skips): array {
                        return $this->routines($reader, $schemas, $canonicalizer, $skips);
                    },
                    SchemaObjectType::Routine,
                    'routines',
                    $this->session,
                    $skips,
                );

                foreach ($read as $object) {
                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Trigger)) {
                foreach (DatabaseErrorTranslator::attemptBounded(fn (): array => $this->triggers($reader, $schemas, $canonicalizer), SchemaObjectType::Trigger, 'triggers', $this->session, $skips) as $object) {
                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Event)) {
                foreach (DatabaseErrorTranslator::attemptBounded(fn (): array => $this->events($reader, $schemas, $canonicalizer), SchemaObjectType::Event, 'events', $this->session, $skips) as $object) {
                    $objects[] = $object;
                }
            }

            $objects = new TablePrefix($request->tablePrefix, $request->prefixScope)->applyTo($objects, $skips);
            $objects = IndexComprehension::classify($objects, $skips);

            // Last, because it reads the comprehension verdict the line above writes: a rule asking
            // which indexes could cover a foreign key must not be handed one nobody can compare.
            $objects = TableMembers::attachTo($objects);

            // The whole-reading budget, checked once at the end. Exceeding it is a named
            // undetermined and not an abort: the objects already read are worth having, and killing
            // the run would throw them away to report a problem the run itself caused.
            $elapsedMs = (int) ((hrtime(true) - $startedAt) / 1_000_000);

            if ($elapsedMs > $this->session->readBudgetMs()) {
                $skips[] = CatalogSkip::for(
                    SchemaObjectType::Table,
                    'the catalog reading',
                    SkipReason::BudgetExceeded,
                    sprintf('the reading took %dms, over the %dms budget', $elapsedMs, $this->session->readBudgetMs()),
                );
            }

            return new CatalogSnapshot($context, $objects, $skips);
        });
    }

    /**
     * How often each index has been read — from `performance_schema`, which may be switched off.
     *
     * MySQL keeps these counters in `performance_schema.table_io_waits_summary_by_index_usage`, and
     * that instrument is a SERVER SETTING: an instance with `performance_schema = OFF` answers
     * nothing at all. So an empty reading here is genuinely ambiguous in a way PostgreSQL's is not,
     * and the unavailable answer is the common case rather than the exotic one.
     *
     * The switch is asked before the view, because the view does not refuse when it is off: the
     * `performance_schema` tables stay present and queryable and answer with an empty set, as
     * `MysqlActivityReader` measured for the lock views. An empty answer read without the switch
     * would report every index as read and never used.
     *
     * There is no counterpart to `pg_stat_database.stats_reset`: the counters run from server start
     * and MySQL records no reset point of its own. So the window is reported as unknown, and a rule
     * that needs one has to say so rather than assume the counters have been running long enough.
     * Reporting a made-up window would be worse than reporting none.
     */
    public function indexUsage(CatalogRequest $request): IndexUsageReading
    {
        return $this->session->read(function (Connection $reader) use ($request): IndexUsageReading {
            $canonicalizer = $this->canonicalizer ?? new CatalogCanonicalizer(IdentifierFolding::Preserve);

            try {
                // The SCOPE resolution runs inside the try as well, and that placement was a defect
                // until a test caught it: those queries read the catalog too, and a failure there
                // escaped the accessor and took the whole audit down — over a set of counters that
                // were never essential to it.
                $rows = $this->indexUsageRows($reader, $request);
            } catch (Throwable) {
                // performance_schema not readable by this role, or a catalog read that failed. Named
                // rather than returned as an empty reading: "no index has been used" and "nobody
                // could look" are different statements and only one of them is a finding.
                return IndexUsageReading::unavailable();
            }

            // The switch is off, and the empty view behind it says nothing about the indexes.
            if ($rows === null) {
                return IndexUsageReading::unavailable();
            }

            $scans = [];

            foreach ($rows as $row) {
                // Keyed by the index's qualified name the catalog reader produces — schema, table,
                // index — because MySQL names an index by its TABLE and a schema-only key would
                // collide across tables that both call an index `idx_created`.
                $relation = $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));
                $scans[$relation.'.'.$canonicalizer->memberName($this->str($row, 'name'))] = (int) ($row['scans'] ?? 0);
            }

            // No stats_reset counterpart exists on this engine, so the window start is unknown and
            // stays unknown. A rule needing one must say so.
            return new IndexUsageReading($scans);
        });
    }

    /**
     * The next AUTO_INCREMENT value behind each primary key that can run out.
     *
     * ## Why not `information_schema.TABLES.AUTO_INCREMENT`
     *
     * That column is served from cached statistics. Measured on MySQL 8.0.36 with
     * `information_schema_stats_expiry` at its default of 86400: it still answered 4 after five more
     * inserts, and still 4 after `ALTER TABLE ... AUTO_INCREMENT = 4000000000`. A SET_VAR hint cannot
     * change the setting for one statement (warning 3637), and setting it for the session would make
     * every later statistics read on this connection fetch fresh numbers for every table, which is
     * the expensive path the statistics reader stays off on purpose. `SHOW CREATE TABLE` reports the
     * value the engine holds, so it is read there, one statement per key.
     *
     * ## Only the keys that can run out
     *
     * A single-column AUTO_INCREMENT primary key of a type narrower than `BIGINT`. A `BIGINT` key is
     * left out, so a schema of modern Laravel tables sends no statement at all. The list comes from
     * static `information_schema` columns, which no statistics cache stands in front of.
     *
     * A table whose statement fails, a metadata lock not granted in time or a table dropped since the
     * list was read, is reported unread on its own, and the other keys are still read.
     */
    public function keyCounters(CatalogRequest $request): KeyCounterReading
    {
        return $this->session->read(function (Connection $reader) use ($request): KeyCounterReading {
            try {
                $canonicalizer = $this->canonicalizer ?? new CatalogCanonicalizer(
                    IdentifierFolding::forLowerCaseTableNames((int) $this->scalar($reader, 'SELECT @@GLOBAL.lower_case_table_names AS v')),
                );

                $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
                    ->apply([$this->scalar($reader, 'SELECT DATABASE() AS v')], $this->existingSchemas($reader));

                $keys = $this->rows($reader, <<<'SQL'
                    SELECT c.TABLE_SCHEMA AS `schema`,
                           c.TABLE_NAME   AS `name`
                    FROM information_schema.COLUMNS c
                    JOIN information_schema.TABLES t
                      ON t.TABLE_SCHEMA = c.TABLE_SCHEMA
                     AND t.TABLE_NAME = c.TABLE_NAME
                     AND t.TABLE_TYPE = 'BASE TABLE'
                    WHERE c.TABLE_SCHEMA IN (SCHEMA_LIST)
                      AND c.COLUMN_KEY = 'PRI'
                      AND c.EXTRA LIKE '%auto_increment%'
                      AND c.DATA_TYPE IN ('tinyint', 'smallint', 'mediumint', 'int')
                      AND NOT EXISTS (
                          SELECT 1 FROM information_schema.COLUMNS o
                          WHERE o.TABLE_SCHEMA = c.TABLE_SCHEMA
                            AND o.TABLE_NAME = c.TABLE_NAME
                            AND o.COLUMN_KEY = 'PRI'
                            AND o.COLUMN_NAME <> c.COLUMN_NAME
                      )
                    ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME
                    SQL, $schemas);
            } catch (Throwable $failure) {
                return KeyCounterReading::unavailable(new CompositeCredentialRedactor()->redact($failure->getMessage()));
            }

            $counters = [];

            foreach ($keys as $row) {
                $schema = $this->str($row, 'schema');
                $table = $this->str($row, 'name');

                try {
                    $next = $this->nextAutoIncrement($reader, $schema, $table);
                    $counter = $next === null
                        ? new KeyCounter('AUTO_INCREMENT', KeyCounterState::Unread, failure: 'SHOW CREATE TABLE returned no table definition')
                        : ($next > 1
                            ? new KeyCounter('AUTO_INCREMENT', KeyCounterState::Read, $next - 1)
                            : new KeyCounter('AUTO_INCREMENT', KeyCounterState::Unused));
                } catch (Throwable $failure) {
                    $counter = new KeyCounter('AUTO_INCREMENT', KeyCounterState::Unread, failure: new CompositeCredentialRedactor()->redact($failure->getMessage()));
                }

                $counters[$canonicalizer->qualified($schema, $table)] = $counter;
            }

            return new KeyCounterReading($counters);
        });
    }

    /**
     * The value the next insert into this table would take, or null when there is no definition.
     *
     * Read from the table options after the column list, where `SHOW CREATE TABLE` writes
     * `AUTO_INCREMENT=n`. It leaves the option out while the counter is still at its start, so a
     * definition without it is a counter that has handed out nothing, and 1 is returned.
     */
    #[RawSql(
        reason: 'SHOW CREATE TABLE is the one statement that reports a fresh AUTO_INCREMENT; information_schema.TABLES serves a cached one',
        interpolation: 'the schema and table names come from information_schema and go through quoteIdentifier(); MySQL binds no identifier',
    )]
    private function nextAutoIncrement(Connection $reader, string $schema, string $table): ?int
    {
        $row = (array) ($reader->select(sprintf(
            'SHOW CREATE TABLE %s.%s',
            $this->quoteIdentifier($schema),
            $this->quoteIdentifier($table),
        ))[0] ?? []);

        $definition = $row['Create Table'] ?? null;

        if (! is_string($definition) || $definition === '') {
            return null;
        }

        return preg_match('/^\).*\bAUTO_INCREMENT=(\d+)/m', $definition, $match) === 1 ? (int) $match[1] : 1;
    }

    /** Backtick-quote an identifier, doubling any embedded backtick. */
    private function quoteIdentifier(string $identifier): string
    {
        return '`'.str_replace('`', '``', $identifier).'`';
    }

    /**
     * The usage counters of the indexes in scope, or null when `performance_schema` is not on.
     *
     * Anything but 1 leaves the counters unread: a value this reader cannot place is not evidence
     * that they are being kept. Asked first, so a server with the switch off is never sent the view.
     *
     * @return list<array<string, scalar|null>>|null
     */
    private function indexUsageRows(Connection $reader, CatalogRequest $request): ?array
    {
        if ($this->scalar($reader, 'SELECT @@performance_schema AS v') !== '1') {
            return null;
        }

        $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
            ->apply([$this->scalar($reader, 'SELECT DATABASE() AS v')], $this->existingSchemas($reader));

        return $this->rows($reader, <<<'SQL'
            SELECT OBJECT_SCHEMA AS `schema`,
                   OBJECT_NAME   AS relation,
                   INDEX_NAME    AS `name`,
                   COUNT_STAR    AS scans
            FROM performance_schema.table_io_waits_summary_by_index_usage
            WHERE OBJECT_SCHEMA IN (SCHEMA_LIST) AND INDEX_NAME IS NOT NULL
            ORDER BY OBJECT_SCHEMA, OBJECT_NAME, INDEX_NAME
            SQL, $schemas);
    }

    /**
     * A table's comment, or null when it has none — and MySQL makes that harder than it sounds.
     *
     * Two normalizations, both measured against 8.4.10, and both silent failures without them:
     *
     * - **An absent comment is the EMPTY STRING here**, where PostgreSQL returns NULL. Passing it
     *   through would make every undocumented table look documented with a zero-length description.
     * - **A VIEW carries the literal word `VIEW` in `TABLE_COMMENT`.** Not a comment somebody wrote
     *   — the server puts it there:
     *
     *   ```
     *   SELECT TABLE_NAME, TABLE_COMMENT FROM information_schema.TABLES;
     *     no_c    →  ''
     *     v       →  'VIEW'
     *     with_c  →  'documented'
     *   ```
     *
     *   A rule reading that as documentation would report every view in every schema as documented,
     *   in the direction nobody checks. So it is discarded for a view only: a table genuinely
     *   commented `VIEW` — odd, but a person's choice — keeps its comment.
     */
    private function tableComment(?string $raw, bool $isView): ?string
    {
        if ($raw === null || trim($raw) === '') {
            return null;
        }

        return $isView && $raw === 'VIEW' ? null : $raw;
    }

    /**
     * @param  list<string>  $schemas
     * @return list<array<string, scalar|null>>
     */
    private function tables(Connection $reader, array $schemas): array
    {
        return $this->rows($reader, <<<'SQL'
            SELECT t.TABLE_SCHEMA      AS `schema`,
                   t.TABLE_NAME        AS `name`,
                   t.TABLE_TYPE        AS table_type,
                   t.ENGINE            AS engine,
                   t.TABLE_COLLATION   AS collation,
                   c.CHARACTER_SET_NAME AS charset,
                   t.ROW_FORMAT        AS row_format,
                   t.TABLE_COMMENT     AS `comment`
            FROM information_schema.TABLES t
            LEFT JOIN information_schema.COLLATIONS c ON c.COLLATION_NAME = t.TABLE_COLLATION
            WHERE t.TABLE_SCHEMA IN (SCHEMA_LIST)
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME
            SQL, $schemas);
    }

    /**
     * The character set and collation each database in scope hands to anything created without one.
     *
     * ## Why this is read at all, when every table already carries its own
     *
     * Because the database default is what the NEXT table inherits. A schema whose tables are all
     * `utf8mb4` while the database itself defaults to `latin1` is one hand-written `CREATE TABLE`
     * away from a column that silently cannot hold an emoji — and nothing in the tables already
     * present says so. The fact is invisible exactly where it does its damage, which is the argument
     * for reading it.
     *
     * ## Why it travels as a Collation object
     *
     * {@see SchemaObjectType::Collation} is documented as "a collation, database-wide or explicitly
     * created", and a database-wide collation is precisely what this is. The PostgreSQL reader
     * produces the same type for the same scope; the attributes differ because the two engines hold
     * different facts about it — MySQL has no collation-version drift to record, and inventing empty
     * version attributes to look symmetrical would be a shape without a meaning behind it.
     *
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function schemaDefaults(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT SCHEMA_NAME                AS `name`,
                   DEFAULT_CHARACTER_SET_NAME AS charset,
                   DEFAULT_COLLATION_NAME     AS collation
            FROM information_schema.SCHEMATA
            WHERE SCHEMA_NAME IN (SCHEMA_LIST)
            ORDER BY SCHEMA_NAME
            SQL, $schemas);

        return array_map(fn (array $row): SchemaObject => new SchemaObject(
            SchemaObjectType::Collation,
            $canonicalizer->name($this->str($row, 'name')),
            // No parent. A database default belongs to nothing above it, and naming the database as
            // its own parent would make the object look like a member of itself.
            null,
            array_filter([
                'collation_scope' => 'database',
                'charset' => $canonicalizer->collation($this->nullableStr($row, 'charset')),
                'collation' => $canonicalizer->collation($this->nullableStr($row, 'collation')),
            ], static fn (?string $value): bool => $value !== null),
            $this->subjectContext,
        ), $rows);
    }

    /**
     * The triggers on tables in scope, keyed by the table they hang on.
     *
     * ## The identity is the PAIR
     *
     * A trigger name is unique per table rather than per schema, so two tables may each carry an
     * `audit_row` and they are two objects. Keying on the name alone folds them into one whose
     * attributes appear to change with the reading order — drift reported on an unchanged database,
     * which is the failure this suite exists to not have. Argued once on the PostgreSQL side too;
     * the shape of the identity is a property of triggers, not of an engine.
     *
     * ## Here the body is the object, unlike PostgreSQL
     *
     * MySQL stores the action statement inline, so `ACTION_STATEMENT` is what drifts. PostgreSQL's
     * trigger only names a function and its body is compared separately as a routine. The two
     * engines therefore carry different attributes for the same object type, and that is honest
     * rather than untidy: pretending to a shared shape would mean inventing a value on one side.
     *
     * ## `ACTION_ORDER` is compared, and it is not cosmetic
     *
     * MySQL 8.0 made trigger order explicit with `FOLLOWS` and `PRECEDES`. Two triggers whose order
     * is swapped are a different database — the second one sees what the first one wrote — so the
     * order is observable behavior and belongs in the fingerprint.
     *
     * The action statement goes through the SHARED canonicalizer for the reasons argued at
     * {@see CatalogCanonicalizer::routineBody()}. A second normalizer that may disagree with the
     * first about where a body ends is the same defect in green.
     *
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function triggers(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL_WRAP'
        SELECT TRIGGER_SCHEMA     AS `schema`,
               TRIGGER_NAME       AS `name`,
               EVENT_OBJECT_TABLE AS table_name,
               ACTION_TIMING      AS timing,
               EVENT_MANIPULATION AS event,
               ACTION_ORIENTATION AS orientation,
               ACTION_ORDER       AS action_order,
               ACTION_STATEMENT   AS statement
        FROM information_schema.TRIGGERS
        WHERE TRIGGER_SCHEMA IN (SCHEMA_LIST)
        ORDER BY TRIGGER_SCHEMA, EVENT_OBJECT_TABLE, ACTION_ORDER, TRIGGER_NAME
        SQL_WRAP, $schemas);

        $triggers = [];

        foreach ($rows as $row) {
            $schema = $this->str($row, 'schema');
            $table = $this->str($row, 'table_name');

            $qualified = $canonicalizer->qualified($schema, $table).'.'.$canonicalizer->memberName($this->str($row, 'name'));

            $triggers[] = new SchemaObject(
                SchemaObjectType::Trigger,
                $qualified,
                $canonicalizer->name($schema),
                [
                    'timing' => mb_strtolower($this->str($row, 'timing')),
                    'event' => mb_strtolower($this->str($row, 'event')),
                    'orientation' => mb_strtolower($this->str($row, 'orientation')),
                    'action_order' => $this->str($row, 'action_order'),
                    'statement' => $canonicalizer->routineBody($this->str($row, 'statement')),
                ],
                $this->subjectContext,
            );
        }

        return $triggers;
    }

    /**
     * Every scheduled event in scope — the one object type PostgreSQL has no answer for.
     *
     * ## Four of this table's columns are read and then deliberately not compared
     *
     * `information_schema.EVENTS` mixes the schedule with the schedule's HISTORY, and the history
     * moves without anybody touching the database. `LAST_EXECUTED` advances on every run; `STARTS`
     * silently inherits the creation timestamp when the declaration omits it. Both are read — a
     * report showing when an event last ran is useful — and both are registered in
     * {@see CatalogObjectFingerprint::VOLATILE_ATTRIBUTES} so no comparison reads them.
     *
     * ## `status` and `execution_status` are two names for two different facts
     *
     * A RECURRING event that is DISABLED was disabled by somebody, and that is drift worth
     * reporting. A ONE TIME event declared `ON COMPLETION PRESERVE` sets itself to DISABLED the
     * instant it fires — measured on 8.4.10 — and that is the event working.
     *
     * The same word, two meanings, so two attribute names: only `execution_status` is volatile. A
     * single `status` would have forced a choice between reporting drift nobody caused and hiding a
     * deliberate `ALTER EVENT ... DISABLE`.
     *
     * `CREATED`, `LAST_ALTERED` and `ORIGINATOR` are not read at all. They describe when and by
     * which server the row was written, which is not a property of the schema — the same line the
     * trigger reader above draws.
     *
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function events(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL_WRAP'
        SELECT EVENT_SCHEMA     AS `schema`,
               EVENT_NAME       AS `name`,
               EVENT_TYPE       AS event_type,
               EXECUTE_AT       AS execute_at,
               INTERVAL_VALUE   AS interval_value,
               INTERVAL_FIELD   AS interval_field,
               STARTS           AS starts,
               ENDS             AS ends,
               STATUS           AS status,
               ON_COMPLETION    AS on_completion,
               TIME_ZONE        AS time_zone,
               SQL_MODE         AS sql_mode,
               LAST_EXECUTED    AS last_executed,
               EVENT_DEFINITION AS definition
        FROM information_schema.EVENTS
        WHERE EVENT_SCHEMA IN (SCHEMA_LIST)
        ORDER BY EVENT_SCHEMA, EVENT_NAME
        SQL_WRAP, $schemas);

        $events = [];

        foreach ($rows as $row) {
            $schema = $this->str($row, 'schema');

            // ONE TIME / RECURRING, as MySQL spells it. It decides which of the two status names the
            // reading uses, so it is normalized once here rather than compared as free text.
            $recurring = mb_strtolower($this->str($row, 'event_type')) === 'recurring';
            $status = mb_strtolower($this->str($row, 'status'));

            $events[] = new SchemaObject(
                SchemaObjectType::Event,
                $canonicalizer->name($schema).'.'.$canonicalizer->memberName($this->str($row, 'name')),
                $canonicalizer->name($schema),
                array_filter([
                    'event_type' => $recurring ? 'recurring' : 'one_time',
                    // Absent rather than null on the side that does not have them: a recurring event
                    // has no EXECUTE_AT and a one-shot has no interval, and a key that is missing
                    // reads as "nothing here" instead of a value a rule would have to second-guess.
                    'execute_at' => $this->nullableStr($row, 'execute_at'),
                    'interval_value' => $this->nullableStr($row, 'interval_value'),
                    'interval_field' => $this->lowered($this->nullableStr($row, 'interval_field')),
                    // ENDS is never implied — NULL when undeclared — so unlike STARTS it is always
                    // something somebody wrote, and it is compared.
                    'ends' => $this->nullableStr($row, 'ends'),
                    'status' => $recurring ? $status : null,
                    'execution_status' => $recurring ? null : $status,
                    'on_completion' => mb_strtolower($this->str($row, 'on_completion')),
                    'time_zone' => $this->str($row, 'time_zone'),
                    'sql_mode' => $this->str($row, 'sql_mode'),
                    'starts' => $this->nullableStr($row, 'starts'),
                    'last_executed' => $this->nullableStr($row, 'last_executed'),
                ], static fn (?string $value): bool => $value !== null),
                $this->subjectContext,
            );
        }

        return $events;
    }

    /** Lower-cases a value MySQL spells in capitals, without inventing one where there is none. */
    private function lowered(?string $value): ?string
    {
        return $value === null ? null : mb_strtolower($value);
    }

    /**
     * Every stored function and procedure in scope, with a body that compares.
     *
     * ## The key needs no argument list, unlike PostgreSQL's
     *
     * MySQL does not overload: a schema plus a name identifies a routine, and `CREATE PROCEDURE` on
     * an existing name is an error rather than a second routine. So the qualified name is the whole
     * identity here, while the PostgreSQL reader has to carry the identity arguments in its key.
     * Two engines, two correct answers — not an inconsistency to reconcile.
     *
     * ## Three columns are read and deliberately not compared
     *
     * `CREATED` and `LAST_ALTERED` are timestamps, so they differ between the live database and a
     * replay by construction. They are not listed under `VOLATILE_ATTRIBUTES`, they are never
     * selected — a value that never enters an attribute map cannot leak out of one, and the volatile
     * list is for fields a rule genuinely wants to read.
     *
     * `DEFINER` is the sharper trap, because it looks like schema and is not. It records the account
     * that ran the CREATE, so a replay executed as a different user would report **every** routine as
     * divergent — a fact about who ran the migration, never about what the migration says.
     *
     * `SQL_MODE` is the same shape of mistake one level down: it freezes the session mode at creation
     * time, so a replay under a different client setting diverges on every routine at once. It does
     * change semantics, which is why the omission is stated here rather than left to be noticed — a
     * check on the mode belongs to a rule about the CONNECTION, not to a schema comparison.
     *
     * ## The body
     *
     * `ROUTINE_DEFINITION` is the stored text, with no reconstruction — MySQL has no counterpart to
     * `pg_get_functiondef()`. It goes through the same {@see CatalogCanonicalizer::routineBody()} as
     * the PostgreSQL side, so the two engines cannot drift apart on what "the same body" means.
     *
     * It also comes back NULL for a routine the reader may see but not read the source of, and that
     * state is ordinary rather than exotic. Measured against MySQL 8.4, three privilege sets and three
     * different answers:
     *
     *     SELECT only                       → the row is not visible at all
     *     SELECT + EXECUTE                  → the row is visible, ROUTINE_DEFINITION is NULL
     *     SELECT + EXECUTE + SHOW_ROUTINE   → the definition comes back
     *
     * The middle one is where an ordinary application role lands: `EXECUTE` is granted so the app can
     * call the function, and `SHOW_ROUTINE` is a separate GLOBAL privilege nobody grants by accident.
     *
     * So it is reported as a named skip that says which grant is missing — never compared as an empty
     * body. Comparing it would be worse than silence: drift reads the live database against a replay
     * of the migrations, so an unreadable body would come back `''` on one side and real SQL on the
     * other, and every routine in the project would be reported as divergent at once. The finding
     * would say "somebody changed this" when the truth is "we were not allowed to look".
     *
     * @param  list<string>  $schemas
     * @param  list<CatalogSkip>  $skips  appended to for every routine whose source is unreadable
     * @return list<SchemaObject>
     */
    private function routines(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer, array &$skips): array
    {
        $rows = $this->rows($reader, <<<'SQL_WRAP'
        SELECT ROUTINE_SCHEMA      AS `schema`,
               ROUTINE_NAME        AS `name`,
               ROUTINE_TYPE        AS kind,
               ROUTINE_BODY        AS body_language,
               EXTERNAL_LANGUAGE   AS external_language,
               DTD_IDENTIFIER      AS result,
               IS_DETERMINISTIC    AS is_deterministic,
               SQL_DATA_ACCESS     AS data_access,
               SECURITY_TYPE       AS security_type,
               ROUTINE_DEFINITION  AS body
        FROM information_schema.ROUTINES
        WHERE ROUTINE_SCHEMA IN (SCHEMA_LIST)
        ORDER BY ROUTINE_SCHEMA, ROUTINE_NAME
        SQL_WRAP, $schemas);

        $routines = [];

        foreach ($rows as $row) {
            $qualified = $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'));
            $body = $this->nullableStr($row, 'body');

            if ($body === null) {
                $skips[] = CatalogSkip::for(
                    SchemaObjectType::Routine,
                    $qualified,
                    SkipReason::InsufficientPrivilege,
                    'information_schema lists the routine but blanks ROUTINE_DEFINITION, so its body '
                    .'cannot be compared. Grant this account SHOW_ROUTINE, or exclude the routine.',
                );

                continue;
            }

            $language = $this->str($row, 'body_language');

            $routines[] = new SchemaObject(
                SchemaObjectType::Routine,
                $qualified,
                $canonicalizer->name($this->str($row, 'schema')),
                array_filter([
                    // Spelled out in the DRIVER, as on the PostgreSQL side: the core stays free of
                    // engine vocabulary, and a report reads better for it.
                    'routine_kind' => $this->str($row, 'kind') === 'PROCEDURE' ? 'procedure' : 'function',
                    'language' => mb_strtolower($language === 'SQL' ? $language : $this->str($row, 'external_language')),
                    // A procedure returns nothing, and MySQL says so with NULL rather than an empty
                    // string. The key is absent instead of blank, so a rule asking about the result
                    // type of a procedure gets "nothing here" rather than a value to second-guess —
                    // the same shape as the engine and collation of a view above.
                    'result' => $this->nullableStr($row, 'result'),
                    'deterministic' => $this->str($row, 'is_deterministic') === 'YES' ? 'yes' : 'no',
                    'data_access' => mb_strtolower($this->str($row, 'data_access')),
                    'security_definer' => $this->str($row, 'security_type') === 'DEFINER' ? 'yes' : 'no',
                    'body' => $canonicalizer->routineBody($body),
                ], static fn (?string $value): bool => $value !== null),
                $this->subjectContext,
            );
        }

        return $routines;
    }

    /**
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function columns(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT TABLE_SCHEMA           AS `schema`,
                   TABLE_NAME             AS relation,
                   COLUMN_NAME            AS `name`,
                   COLUMN_TYPE            AS raw_type,
                   IS_NULLABLE            AS is_nullable,
                   COLUMN_DEFAULT         AS column_default,
                   EXTRA                  AS extra,
                   GENERATION_EXPRESSION  AS generation_expression,
                   COLLATION_NAME         AS collation,
                   COLUMN_COMMENT         AS `comment`,
                   CHARACTER_SET_NAME     AS charset,
                   CHARACTER_MAXIMUM_LENGTH AS max_length,
                   NUMERIC_PRECISION      AS numeric_precision,
                   NUMERIC_SCALE          AS numeric_scale
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA IN (SCHEMA_LIST)
            ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION
            SQL, $schemas);

        return array_map(function (array $row) use ($canonicalizer): SchemaObject {
            $relation = $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));
            $extra = $this->str($row, 'extra');
            $type = $canonicalizer->type(
                $this->str($row, 'raw_type'),
                $this->nullableInt($row, 'max_length'),
                $this->nullableInt($row, 'numeric_precision'),
                $this->nullableInt($row, 'numeric_scale'),
            );

            return new SchemaObject(
                SchemaObjectType::Column,
                $relation.'.'.$canonicalizer->memberName($this->str($row, 'name')),
                $relation,
                [
                    'type' => $type->name,
                    'raw_type' => $type->raw,
                    // Empty rather than NULL when absent, like the table's — normalized to one shape
                    // so a rule does not have to know which engine it is reading.
                    'comment' => ($c = trim((string) $this->nullableStr($row, 'comment'))) === '' ? null : $c,
                    'unsigned' => $type->unsigned,
                    'not_null' => $this->str($row, 'is_nullable') === 'NO',
                    'default' => $canonicalizer->defaultExpression($this->literalDefault($this->nullableStr($row, 'column_default'), $extra, $type)),
                    // MySQL packs several unrelated facts into EXTRA. They are read out here rather
                    // than left as one string, because a rule asking "is this generated?" should not
                    // have to parse a field that also says `auto_increment` and `DEFAULT_GENERATED`.
                    //
                    // `auto_increments`, not `auto_increment`, and the extra letter is a defect fix.
                    // The volatile register drops the attribute named `auto_increment` on the
                    // grounds that it is "MySQL's next value for the table" — a counter that moves
                    // on every insert. That counter is read nowhere in this package. What the name
                    // collided with was this: a boolean saying whether the column auto-increments,
                    // which is a genuine schema fact. So a column that gained or lost AUTO_INCREMENT
                    // was invisible to the drift comparison — measured, and losing it on a primary
                    // key is the moment inserts start failing.
                    'auto_increments' => str_contains($extra, 'auto_increment'),
                    'generated' => str_contains($extra, 'GENERATED') && ! str_contains($extra, 'DEFAULT_GENERATED'),
                    'generation_expression' => $this->nullableStr($row, 'generation_expression'),
                    'collation' => $canonicalizer->collation($this->nullableStr($row, 'collation')),
                    // NULL on every non-character column — a BLOB, an INT, a DATE. Kept as null
                    // rather than folded to '' so a rule can tell "this column has no character set
                    // because it holds no characters" from "the reading did not learn one".
                    'charset' => $canonicalizer->collation($this->nullableStr($row, 'charset')),
                ],
                $this->subjectContext,
            );
        }, $rows);
    }

    /**
     * A literal default of a character or temporal column in quotes, the way `SHOW CREATE TABLE`
     * writes it, and any other default as the catalog returned it.
     *
     * `COLUMN_DEFAULT` returns a literal without its quotes (`a  b`, `now()`, `it's`) and an
     * expression as written (`CURRENT_TIMESTAMP`, `uuid()`). The canonicalizer leaves a quoted
     * literal alone and folds what stands outside one, so a literal has to arrive quoted for its
     * value to survive: unquoted, two spaces would become one and the text `now()` would become
     * `CURRENT_TIMESTAMP`. MySQL marks an expression default with `DEFAULT_GENERATED` in `EXTRA`,
     * on a view's column as well, so a default without that mark is a literal. A number stays as it
     * is, the way PostgreSQL returns it, and so do a binary column's `0x…` and a bit column's
     * `b'…'`, which the catalog already spells as literals.
     */
    private function literalDefault(?string $default, string $extra, CanonicalType $type): ?string
    {
        if ($default === null || str_contains($extra, 'DEFAULT_GENERATED') || ! in_array($type->name, self::QUOTED_LITERAL_TYPES, true)) {
            return $default;
        }

        return "'".str_replace("'", "''", $default)."'";
    }

    /**
     * Indexes, folded from one row per COLUMN into one object per index.
     *
     * `STATISTICS` is a per-column view — a three-column index is three rows — so a reader that
     * mapped rows to objects would report three indexes where there is one, and every rule counting
     * indexes would be wrong by a factor nobody could predict.
     *
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function indexes(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT TABLE_SCHEMA  AS `schema`,
                   TABLE_NAME    AS relation,
                   INDEX_NAME    AS `name`,
                   NON_UNIQUE    AS non_unique,
                   SEQ_IN_INDEX  AS seq,
                   COLUMN_NAME   AS column_name,
                   COLLATION     AS direction,
                   INDEX_TYPE    AS index_type,
                   IS_VISIBLE    AS is_visible,
                   -- The PREFIX LENGTH, and it is not a detail: `KEY (email(20))` indexes the first
                   -- 20 CHARACTERS (bytes, for a binary string), not the column, and reports the
                   -- column name exactly as a full-column key does. A reader that skipped this would
                   -- hand a redundancy rule two indexes it cannot tell apart, and the rule would
                   -- advise dropping the wrong one.
                   --
                   -- The unit is the engine's, not a choice: the INFORMATION_SCHEMA STATISTICS page
                   -- defines SUB_PART as "the number of indexed CHARACTERS if the column is only
                   -- partly indexed". Under utf8mb4 those
                   -- 20 characters are up to 80 bytes, and prefix length is exactly the decision
                   -- somebody makes while reading this.
                   SUB_PART      AS sub_part,
                   EXPRESSION    AS expression
            FROM information_schema.STATISTICS
            WHERE TABLE_SCHEMA IN (SCHEMA_LIST)
            ORDER BY TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX
            SQL, $schemas);

        /** @var array<string, array{row: array<string, scalar|null>, columns: list<array{name: string, descending: bool}>, functional: bool, prefixed: bool, expression: string|null}> $grouped */
        $grouped = [];

        foreach ($rows as $row) {
            $key = $this->str($row, 'schema').'.'.$this->str($row, 'relation').'.'.$this->str($row, 'name');

            $grouped[$key] ??= ['row' => $row, 'columns' => [], 'functional' => false, 'prefixed' => false, 'expression' => null];

            if ($this->nullableInt($row, 'sub_part') !== null) {
                // Any prefixed column makes the whole index one this package will not compare: a
                // key over the first 20 characters of a column answers a different question from a
                // key over the column, and the two are indistinguishable by name alone.
                $grouped[$key]['prefixed'] = true;
            }

            $column = $this->nullableStr($row, 'column_name');

            if ($column === null) {
                // A FUNCTIONAL KEY PART. MySQL reports it with a null COLUMN_NAME and carries the
                // expression in EXPRESSION -- one row per key position, exactly as it reports a
                // plain column, since 8.0.13. So the expression is recorded AS that key position,
                // which is the shape PostgreSQL's per-position `pg_get_indexdef()` already
                // produces, and one question about an index gets one answer whichever engine
                // answered it.
                //
                // It used to be recorded only BESIDE the index, and {@see IndexComprehension} then
                // refused every such index as not understood while PostgreSQL compared the same
                // index without trouble. Measured against the fixture catalog on both engines:
                // `customers_lower_name_idx` arrived with an empty key list here and with
                // `lower(display_name::text)` there. The difference was this reading, never the
                // server -- EXPRESSION was already being selected, and then dropped on the floor.
                $grouped[$key]['functional'] = true;
                $expression = $this->nullableStr($row, 'expression');

                // First one wins, and it is the index's own expression rather than the first row's:
                // `KEY (a, (lower(b)))` carries no EXPRESSION on its leading row, so reading the
                // attribute off that row reported null for an index that plainly has one.
                $grouped[$key]['expression'] ??= $expression;

                // `??` rather than a branch. On 8.0.13+ a null COLUMN_NAME always arrives with
                // EXPRESSION filled -- measured on 8.4.10 -- so a guard written for the other case is a
                // line no run can enter. The empty name keeps the same fail-closed behavior without
                // one: a key position naming nothing shows no parenthesis among the key columns, so
                // {@see IndexComprehension} refuses the index rather than comparing an empty list.
                $column = $expression ?? '';
            }

            $grouped[$key]['columns'][] = [
                'name' => $column,
                // Despite the column being called COLLATION, this is the sort DIRECTION: A or D.
                'descending' => $this->str($row, 'direction') === 'D',
            ];
        }

        return array_values(array_map(function (array $index) use ($canonicalizer): SchemaObject {
            $row = $index['row'];
            $relation = $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));

            return new SchemaObject(
                SchemaObjectType::Index,
                $relation.'.'.$canonicalizer->memberName($this->str($row, 'name')),
                $relation,
                [
                    'method' => mb_strtolower($this->str($row, 'index_type')),
                    'unique' => $this->str($row, 'non_unique') === '0',
                    'primary' => $this->str($row, 'name') === 'PRIMARY',
                    // Always false, and STATED rather than left absent. MySQL has no counterpart to
                    // PostgreSQL's NULLS NOT DISTINCT — measured on 8.4: three rows sharing every
                    // other column, each with a NULL in one member, coexist under a UNIQUE KEY. An
                    // absent attribute would read as "unknown", and a rule would answer undetermined
                    // on every MySQL table over a question this engine settles the same way always.
                    'nulls_not_distinct' => false,
                    // MySQL has no INCLUDE payload at all — no covering-index syntax of any kind —
                    // so this is constantly false and STATED rather than left absent, for the same
                    // reason as the flag above: an absent attribute would read as "unknown".
                    'has_include' => false,
                    // Read from SUB_PART: an index over the first N characters of a column (bytes,
                    // for a binary string), which reports the same column NAME as a full-column key.
                    // MySQL's own shape, with no PostgreSQL counterpart.
                    'prefixed_columns' => $index['prefixed'],
                    'columns' => $canonicalizer->indexColumns($index['columns']),
                    // Names only, in order — the shape a foreign-key coverage question compares
                    // against. `columns` above carries the sort direction, which is a different
                    // fact and would make an otherwise identical index look different across
                    // engines.
                    'key_columns' => implode(', ', array_map(
                        static fn (array $column): string => (string) $column['name'],
                        $index['columns'],
                    )),
                    'functional' => $index['functional'],
                    // An invisible index exists, costs writes, and the optimizer ignores it — a fact
                    // with no PostgreSQL counterpart and one a redundancy rule must not miss.
                    'visible' => $this->str($row, 'is_visible') !== 'NO',
                    // The index's expression, collected across its key parts rather than read off
                    // its leading row -- see the grouping above for why that distinction has teeth.
                    'expression' => $index['expression'],
                ],
                $this->subjectContext,
            );
        }, $grouped));
    }

    /**
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function constraints(Connection $reader, array $schemas, CatalogCanonicalizer $canonicalizer): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT c.CONSTRAINT_SCHEMA  AS `schema`,
                   c.TABLE_NAME         AS relation,
                   c.CONSTRAINT_NAME    AS `name`,
                   c.CONSTRAINT_TYPE    AS constraint_type,
                   c.ENFORCED           AS enforced
            FROM information_schema.TABLE_CONSTRAINTS c
            WHERE c.CONSTRAINT_SCHEMA IN (SCHEMA_LIST)
            ORDER BY c.CONSTRAINT_SCHEMA, c.TABLE_NAME, c.CONSTRAINT_NAME
            SQL, $schemas);

        $referential = $this->referentialHalves($reader, $schemas);
        $columns = $this->keyColumns($reader, $schemas);

        return array_map(function (array $row) use ($canonicalizer, $referential, $columns): SchemaObject {
            // A foreign key's actions and target, read apart; any other kind of constraint has none.
            $row += $referential[$this->constraintKey($row)] ?? [];
            // The columns, read apart as well; a CHECK constraint has none.
            $row += $columns[$this->constraintKey($row)] ?? [];
            $relation = $canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));

            return new SchemaObject(
                SchemaObjectType::Constraint,
                // Qualified by its TABLE, not by its schema: every table's primary key is called
                // `PRIMARY`, so a name-keyed identity would report one primary key for a database
                // that has hundreds. Measured, on a two-table probe.
                $relation.'.'.$canonicalizer->memberName($this->str($row, 'name')),
                $relation,
                array_filter([
                    'constraint_type' => $this->str($row, 'constraint_type'),
                    'key_columns' => $this->str($row, 'key_columns'),
                    // MySQL can hold a CHECK constraint that is NOT ENFORCED — present, documented
                    // and doing nothing, which is the same shape as PostgreSQL's NOT VALID and just
                    // as invisible to anyone reading the schema.
                    'enforced' => $this->str($row, 'enforced') !== 'NO',
                    'on_update' => $this->referentialAction($row, 'on_update'),
                    'on_delete' => $this->referentialAction($row, 'on_delete'),
                    'referenced_table' => $this->nullableStr($row, 'referenced_table'),
                    // The same table again, qualified and canonicalized — the form a snapshot object
                    // is actually keyed by. `referenced_table` stays exactly as the server spelled
                    // it, because it is what a message quotes; this one is what a lookup joins on,
                    // and deriving it at each call site would put identifier folding in every rule
                    // that ever wants to follow an edge.
                    'referenced_relation' => $this->referencedRelation($row, $canonicalizer),
                    'referenced_columns' => $this->nullableStr($row, 'referenced_columns'),
                ], static fn (string|bool|null $value): bool => $value !== null),
                $this->subjectContext,
            );
        }, $rows);
    }

    /**
     * The referential half of every foreign key in scope, keyed like {@see constraintKey()}.
     *
     * Read apart from the constraints and attached by key, because joined to `TABLE_CONSTRAINTS`
     * MySQL evaluates this view again for every constraint. Measured on MySQL 8.0.36: the joined
     * query took 1.0 s over 1 000 tables and 8.9 s over 3 000, past the five seconds a catalog
     * statement may run, while the two reads apart took 0.09 s and 0.2 s for the same rows.
     *
     * @param  list<string>  $schemas
     * @return array<string, array<string, scalar|null>>
     */
    private function referentialHalves(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT CONSTRAINT_SCHEMA        AS `schema`,
                   TABLE_NAME               AS relation,
                   CONSTRAINT_NAME          AS `name`,
                   UPDATE_RULE              AS on_update,
                   DELETE_RULE              AS on_delete,
                   REFERENCED_TABLE_NAME    AS referenced_table,
                   UNIQUE_CONSTRAINT_SCHEMA AS referenced_schema
            FROM information_schema.REFERENTIAL_CONSTRAINTS
            WHERE CONSTRAINT_SCHEMA IN (SCHEMA_LIST)
            SQL, $schemas);

        $halves = [];

        foreach ($rows as $row) {
            $halves[$this->constraintKey($row)] = [
                'on_update' => $row['on_update'] ?? null,
                'on_delete' => $row['on_delete'] ?? null,
                'referenced_table' => $row['referenced_table'] ?? null,
                'referenced_schema' => $row['referenced_schema'] ?? null,
            ];
        }

        return $halves;
    }

    /**
     * The columns of every constraint in scope, keyed like {@see constraintKey()}: its own in the order
     * it declares them, and for a foreign key the columns on the other side in the same order.
     *
     * The order is the fact rather than a detail. A foreign key is covered only by an index whose LEFT
     * PREFIX is its own list, and position n on the other side pairs with position n here, which is
     * what a rule comparing the two sides' types or collations compares; pairing by name would be wrong
     * the moment the two sides spell a column differently.
     *
     * Joined here rather than with `GROUP_CONCAT`, which cuts its result at `group_concat_max_len`,
     * 1024 bytes by default, with no more than a warning. Measured on MySQL 8.0.36: a primary key over
     * sixteen columns with 64-character names joined to 1054 bytes and was read as 1024, ending inside
     * the sixteenth name.
     *
     * @param  list<string>  $schemas
     * @return array<string, array{key_columns: string, referenced_columns: string|null}>
     */
    private function keyColumns(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT CONSTRAINT_SCHEMA      AS `schema`,
                   TABLE_NAME             AS relation,
                   CONSTRAINT_NAME        AS `name`,
                   COLUMN_NAME            AS column_name,
                   REFERENCED_COLUMN_NAME AS referenced_column
            FROM information_schema.KEY_COLUMN_USAGE
            WHERE CONSTRAINT_SCHEMA IN (SCHEMA_LIST)
            ORDER BY CONSTRAINT_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION
            SQL, $schemas);

        $own = [];
        $referenced = [];

        foreach ($rows as $row) {
            $key = $this->constraintKey($row);
            $own[$key][] = $this->str($row, 'column_name');

            if ($this->nullableStr($row, 'referenced_column') !== null) {
                $referenced[$key][] = $this->str($row, 'referenced_column');
            }
        }

        $columns = [];

        foreach ($own as $key => $names) {
            $columns[$key] = [
                'key_columns' => implode(', ', $names),
                'referenced_columns' => isset($referenced[$key]) ? implode(', ', $referenced[$key]) : null,
            ];
        }

        return $columns;
    }

    /**
     * A constraint's identity across the three reads: schema, table and name, which MySQL keeps
     * unique together, since every primary key is called `PRIMARY`.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function constraintKey(array $row): string
    {
        return $this->str($row, 'schema')."\0".$this->str($row, 'relation')."\0".$this->str($row, 'name');
    }

    /**
     * Every database this server has — the list a configured schema is checked against.
     *
     * `information_schema.SCHEMATA` shows only what the current user may see, and that is the right
     * list here: a database the reader cannot see is one it cannot audit, so reporting it as absent
     * is closer to the truth than returning an empty audit of it.
     *
     * @return list<string>
     */
    private function existingSchemas(Connection $reader): array
    {
        $rows = $this->rows(
            $reader,
            'SELECT SCHEMA_NAME AS schema_name FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME',
            [],
        );

        return array_map(fn (array $row): string => $this->str($row, 'schema_name'), $rows);
    }

    /**
     * The table a foreign key points at, qualified and folded the way snapshot objects are.
     *
     * Null when the constraint is not a foreign key, and null when the server named a table without
     * naming its schema — an edge nobody can follow is better reported as unfollowable than as one
     * pointing somewhere plausible.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function referencedRelation(array $row, CatalogCanonicalizer $canonicalizer): ?string
    {
        $schema = $this->nullableStr($row, 'referenced_schema');
        $table = $this->nullableStr($row, 'referenced_table');

        return $schema === null || $table === null ? null : $canonicalizer->qualified($schema, $table);
    }

    /** @param  array<string, scalar|null>  $row */
    private function referentialAction(array $row, string $key): ?string
    {
        $raw = $this->nullableStr($row, $key);

        return $raw === null ? null : ReferentialAction::read($raw)->value;
    }

    private function resolvedServerVersion(Connection $reader): ResolvedServerVersion
    {
        $version = ServerVersion::parse($this->scalar($reader, 'SELECT VERSION() AS v'), 'mysql');

        return $version instanceof ServerVersion
            ? ResolvedServerVersion::detected($version)
            : ResolvedServerVersion::unresolvable();
    }

    /**
     * Run one catalog query with the schema scope bound in.
     *
     * The placeholder is expanded here rather than interpolated: `information_schema` without a
     * schema filter is a full scan of the data dictionary on an instance with many databases — the
     * audit would become the load it was sent to look for, and it would read databases nobody asked
     * about.
     *
     * ## `$sql` is typed `literal-string`, and that is enforcement rather than decoration
     *
     * This helper substitutes a placeholder run into a statement, so the statement itself must be
     * the author's own text — every caller in this class passes a constant, and until this line
     * said so, nothing checked it. PHPStan now refuses a caller that hands over anything a runtime
     * value could have reached, at the boundary rather than in review.
     *
     * It also completes a proof one layer up. The package's own injection rule reported this line:
     * with `$sql` opaque it could not tell a placeholder run from a value, and "a runtime value is
     * assembled into the text of this statement" was a claim about a shape it could not see. The
     * narrower type makes the claim decidable and the finding correctly disappears — the rule was
     * not loosened, the code stated what was already true of it.
     *
     * @param  literal-string  $sql
     * @param  list<string>  $schemas
     * @return list<array<string, scalar|null>>
     */
    #[RawSql(reason: 'information_schema catalog SQL with a variable-length IN (...). The template is typed literal-string so it is provably the package own text, and the schema names travel as bindings')]
    private function rows(Connection $reader, string $sql, array $schemas): array
    {
        // An empty scope must select nothing rather than everything. `IN ()` is a syntax error, so
        // a placeholder that can never match stands in — the failure direction that reads nothing
        // is the safe one for a reader that is not supposed to wander.
        $placeholders = $schemas === [] ? "''" : implode(', ', array_fill(0, count($schemas), '?'));

        $result = $reader->select(str_replace('SCHEMA_LIST', $placeholders, $sql), $schemas);

        $rows = [];

        foreach ($result as $row) {
            $narrowed = [];

            foreach ((array) $row as $key => $value) {
                $narrowed[(string) $key] = is_scalar($value) ? $value : null;
            }

            $rows[] = $narrowed;
        }

        return $rows;
    }

    /**
     * One scalar value from a one-row statement.
     *
     * `literal-string` for the same reason {@see rows()} carries it, and it propagated here on its
     * own: this method hands its argument straight through, so the promise it makes has to be the
     * promise it keeps. PHPStan pointed that out at the boundary the moment the stronger type went
     * on, which is what enforcement looks like from the inside.
     *
     * @param  literal-string  $sql
     */
    private function scalar(Connection $reader, string $sql): string
    {
        return $this->str($this->rows($reader, $sql, [])[0] ?? [], 'v');
    }

    /** @param  array<string, scalar|null>  $row */
    private function str(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        return is_scalar($value) ? (string) $value : '';
    }

    /** @param  array<string, scalar|null>  $row */
    private function nullableStr(array $row, string $key): ?string
    {
        $value = $row[$key] ?? null;

        return is_scalar($value) ? (string) $value : null;
    }

    /** @param  array<string, scalar|null>  $row */
    private function nullableInt(array $row, string $key): ?int
    {
        $value = $row[$key] ?? null;

        return is_scalar($value) ? (int) $value : null;
    }

    /** Whether a throwable was this reader's own budget firing rather than a fault in the catalog. */
    public function isOwnTimeout(Throwable $error): bool
    {
        return $this->session->isOwnTimeout($error);
    }
}
