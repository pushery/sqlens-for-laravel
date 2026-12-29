<?php

declare(strict_types=1);

namespace Pushery\SQLens\Drivers\Pgsql\Catalog;

use Illuminate\Database\Connection;
use Pushery\SQLens\Attributes\RawSql;
use Pushery\SQLens\Catalog\Canonical\CatalogCanonicalizer;
use Pushery\SQLens\Catalog\Canonical\IdentifierFolding;
use Pushery\SQLens\Catalog\Canonical\ReferentialAction;
use Pushery\SQLens\Catalog\CatalogContext;
use Pushery\SQLens\Catalog\CatalogRequest;
use Pushery\SQLens\Catalog\CatalogSkip;
use Pushery\SQLens\Catalog\CatalogSnapshot;
use Pushery\SQLens\Catalog\Degradation\DatabaseErrorTranslator;
use Pushery\SQLens\Catalog\Degradation\PrivilegeProbe;
use Pushery\SQLens\Catalog\PartitionResolver;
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
 * Reads a live PostgreSQL schema out of `pg_catalog`.
 *
 * ## Why `pg_catalog` and not `information_schema`
 *
 * The standard views are a lossy projection of the catalog. They cannot express the things this
 * package most needs: whether an index is `indisvalid` (the corpse a canceled
 * `CREATE INDEX CONCURRENTLY` leaves behind), whether a constraint is `NOT VALID`, which access
 * method an index uses, what a partial index's predicate is. Reading them would mean building an
 * audit suite that is structurally blind to the deploy hazards it exists to find — and paying more
 * for the privilege, because those views are themselves joins over the catalog.
 *
 * ## A fixed query battery, not a query per table
 *
 * The same statements whatever the schema holds: the session's own, the scope, version and privilege
 * reads, and one per kind of object the request wants. The count never grows with the schema, and
 * a test against a real server holds that. The alternative — walk the tables, then ask
 * about each one's columns — turns a 400-table database into 1,600 round trips, and the reader whose
 * whole promise is not to burden a production instance would be the heaviest thing on it.
 *
 * ## What it never does
 *
 * SELECTs against catalog relations, and nothing else: no user table is read, no lock is taken,
 * nothing is written. The session it runs through proves that about itself before the first of these
 * queries is issued ({@see ReaderSession}).
 */
final readonly class PgsqlCatalogReader implements CatalogReader, ReadsKeyCounters
{
    /**
     * The relation kinds this version maps, and to what.
     *
     * `f` (foreign table) is deliberately absent — see {@see FOREIGN_TABLE_SKIP_REASON}.
     *
     * @var array<string, SchemaObjectType>
     */
    private const array RELATION_KINDS = [
        'r' => SchemaObjectType::Table,
        'p' => SchemaObjectType::Table,
        'v' => SchemaObjectType::View,
        'm' => SchemaObjectType::MaterializedView,
        'S' => SchemaObjectType::Sequence,
    ];

    /**
     * Why a foreign table is skipped rather than mapped.
     *
     * A decision, not an oversight: v1 has no rule that reasons about a foreign table, and mapping
     * one would mean carrying a `postgres_fdw` setup through every fixture for a branch nothing
     * reads. It is a named skip so a schema that has one is told about it, rather than
     * returning a snapshot that is short one object.
     */
    private const string FOREIGN_TABLE_SKIP_REASON = 'foreign table not read in v1';

    /**
     * PostgreSQL's own bookkeeping, never part of a reading.
     *
     * `pg_toast` and `pg_temp_*` hold storage the server manages for the user's tables; auditing
     * them would report findings about objects the project never wrote and cannot change.
     */
    private const array SYSTEM_SCHEMAS = ['pg_catalog', 'information_schema', 'pg_toast'];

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
        // Preserve, because PostgreSQL folds an unquoted name while it parses the statement and
        // stores the result: `pg_class` holds `orders` for `CREATE TABLE Orders` and `Orders` for
        // `CREATE TABLE "Orders"`, and those are two tables. Folding what it stored would merge them.
        private CatalogCanonicalizer $canonicalizer = new CatalogCanonicalizer(IdentifierFolding::Preserve),
        private CatalogPrivileges $privileges = new PgsqlCatalogPrivileges,
    ) {
        $this->subjectContext = $subjectContext->withConnection($session->instance());
    }

    /**
     * The object types this reader constructs — asserted here so a caller can read the scope.
     *
     * Ordered as the catalog is walked rather than alphabetically, because that is the order a reader
     * of {@see read()} meets them and a list that agrees with the code is one less thing to check.
     *
     * `pg_trigger` and `pg_proc` are both read — the routine bodies and the trigger bindings drift
     * compares — and the security reader reads `pg_proc` a second time for a different question.
     *
     * @return non-empty-list<SchemaObjectType>
     */
    public function readableObjectTypes(): array
    {
        return [
            SchemaObjectType::Table,
            SchemaObjectType::View,
            SchemaObjectType::MaterializedView,
            SchemaObjectType::Column,
            SchemaObjectType::Index,
            SchemaObjectType::Constraint,
            SchemaObjectType::Sequence,
            SchemaObjectType::Type,
            SchemaObjectType::Collation,
            SchemaObjectType::Routine,
            SchemaObjectType::Trigger,
        ];
    }

    public function read(CatalogRequest $request): CatalogSnapshot
    {
        $startedAt = hrtime(true);

        // Only the queries run inside the read transaction. What follows the last one is PHP over rows
        // already read, and on a large schema it outlasts the session's idle-in-transaction budget:
        // measured with the real reader, 20 000 tables of 12 columns spent 5 064 ms between the last
        // query and the rollback, over the default budget of 5 000 ms. The server ends a transaction
        // left idle that long, and the reading it had finished went with it. Ended first, the
        // transaction also holds no snapshot open while the objects are folded, classified and sorted.
        /** @var array{CatalogContext, list<SchemaObject>, list<CatalogSkip>, array<string, string>|null} $reading */
        $reading = $this->session->read(function (Connection $reader) use ($request): array {
            $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
                ->apply($this->defaultSchemas($reader), $this->existingSchemas($reader));

            $context = CatalogContext::of(
                'pgsql',
                $this->rawServerVersion($reader),
                $this->resolvedServerVersion($reader),
                $schemas,
                $request->tablePrefix,
            );

            $extensions = new ExtensionOwnershipFilter($request->includeExtensionObjects, $request->allowedExtensions);

            $objects = [];
            // Asked before the reading, not inferred from it afterwards: on a managed instance the
            // reading can succeed and still be a statement about nothing, and by then an empty
            // result is indistinguishable from a clean schema.
            $skips = new PrivilegeProbe($this->privileges)->run($reader, $schemas);

            if ($request->schemas === []) {
                // Read into a variable first: a failing reading appends its skip to $skips, and a
                // spread of $skips written in the same expression would take the list from before.
                $leftOut = $this->guarded(SchemaObjectType::Schema, 'the schemas outside the default scope', $reader, fn (): array => $this->schemasTheUserEntryLeftOut($reader, $schemas), $skips);
                $skips = [...$skips, ...$leftOut];
            }
            /** @var array<string, true> $excludedRelations */
            $excludedRelations = [];

            foreach ($this->guarded(SchemaObjectType::Table, 'tables', $reader, fn (): array => $this->relations($reader, $schemas), $skips) as $row) {
                $kind = $this->str($row, 'relkind');
                $qualified = $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'));

                if ($kind === 'f') {
                    $skips[] = CatalogSkip::for(
                        SchemaObjectType::Table,
                        $qualified,
                        SkipReason::UnsupportedDriver,
                        self::FOREIGN_TABLE_SKIP_REASON,
                    );

                    continue;
                }

                // No "unmapped kind" arm here, because the query cannot return one: its relkind
                // filter is DERIVED from this very map (plus the foreign table above). A defensive
                // branch would have been an arm nothing can fire — and an arm that never fires reads
                // as covered while proving nothing.
                $type = self::RELATION_KINDS[$kind];

                if (! $request->wants($type)) {
                    continue;
                }

                $owner = $this->str($row, 'owning_extension');

                if (! $extensions->includes($owner)) {
                    // Named, not dropped. "Why does the audit not mention my spatial tables?"
                    // deserves an answer, and a count of what was excluded is the difference
                    // between a scope decision and a silent absence.
                    $skips[] = CatalogSkip::for($type, $qualified, SkipReason::ExcludedByConfig, $extensions->reasonFor($owner), $owner);
                    $excludedRelations[$qualified] = true;

                    continue;
                }

                $objects[] = new SchemaObject(
                    $type,
                    $qualified,
                    $this->canonicalizer->name($this->str($row, 'schema')),
                    [
                        'relkind' => $kind,
                        'partitioned' => $kind === 'p',
                        'persistence' => $this->str($row, 'persistence'),
                        'comment' => $this->nullableStr($row, 'comment'),
                        // `'true'`, `'false'`, or `''` for a table that carries no such parameter
                        // and therefore runs under the cluster's setting. Kept as the server's own
                        // spelling rather than cast to a bool, because a bool has no third value and
                        // the third value is the ordinary one.
                        'autovacuum_enabled' => $this->str($row, 'autovacuum_enabled'),
                    ] + ($type === SchemaObjectType::Table ? $this->keySequence($row) : []),
                    $this->subjectContext,
                    fromExtension: $owner !== '',
                    isPartition: $this->bool($row, 'is_partition'),
                );
            }

            foreach ([
                [SchemaObjectType::Column, $this->columns(...)],
                [SchemaObjectType::Index, $this->indexes(...)],
                [SchemaObjectType::Constraint, $this->constraints(...)],
            ] as [$type, $query]) {
                if (! $request->wants($type)) {
                    continue;
                }

                // A battery that fails becomes a named skip and the reading continues, under a savepoint
                // of its own, as guarded() says: without it, a column battery the role may not run took
                // the index and constraint batteries with it, each named for the abort instead of read.
                /** @var list<SchemaObject> $read */
                $read = $this->guarded($type, $type->value.'s', $reader, static fn (): array => $query($reader, $schemas), $skips);

                foreach ($read as $object) {
                    // A column of an excluded table is excluded WITH it, and silently: the one skip
                    // on the table already answers "why is spatial_ref_sys not in here?", while a
                    // skip per column would bury that answer under PostGIS's several hundred.
                    if (isset($excludedRelations[$object->parent ?? ''])) {
                        continue;
                    }

                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Type)) {
                $read = $this->guarded(SchemaObjectType::Type, 'types', $reader, function () use ($reader, $schemas, $extensions, &$skips): array {
                    return $this->types($reader, $schemas, $extensions, $skips);
                }, $skips);

                foreach ($read as $object) {
                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Collation)) {
                foreach ($this->guarded(SchemaObjectType::Collation, 'collations', $reader, fn (): array => $this->collations($reader), $skips) as $object) {
                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Routine)) {
                $read = $this->guarded(SchemaObjectType::Routine, 'routines', $reader, function () use ($reader, $schemas, $extensions, &$skips): array {
                    return $this->routines($reader, $schemas, $extensions, $skips);
                }, $skips);

                foreach ($read as $object) {
                    $objects[] = $object;
                }
            }

            if ($request->wants(SchemaObjectType::Trigger)) {
                foreach ($this->guarded(SchemaObjectType::Trigger, 'triggers', $reader, fn (): array => $this->triggers($reader, $schemas), $skips) as $object) {
                    $objects[] = $object;
                }
            }

            // The last query, while the transaction is still open: the partition tree the fold below
            // needs. Without it the partitions stay apart, and the skip says why.
            $partitionParents = $request->reportPartitionsIndividually
                ? null
                : $this->guarded(SchemaObjectType::Table, 'the partitions of partitioned tables', $reader, fn (): array => [$this->partitionParents($reader, $schemas)], $skips)[0] ?? [];

            return [$context, $objects, $skips, $partitionParents];
        });

        [$context, $objects, $skips, $partitionParents] = $reading;

        // Folded last, on the finished object list: the fold needs to see a partition's own
        // indexes to spot a divergent one, and those only exist once every query has run.
        if ($partitionParents !== null) {
            $objects = new PartitionResolver($partitionParents)->fold($objects);
        }

        // After the fold, because a partition's own object is gone by then: applying the prefix
        // first would name each partition in a skip for a table the fold was about to absorb.
        $objects = new TablePrefix($request->tablePrefix, $request->prefixScope)->applyTo($objects, $skips);

        // Last, on what the reading actually reports: an index excluded by the prefix scope or
        // absorbed by the fold must not leave an undetermined behind for an object nobody will
        // see in the snapshot.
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
    }

    /**
     * One reading of the catalog under a savepoint of its own, with its error named as a skip: the
     * reader's own time budget as BudgetExceeded, any other error as the translator classifies it.
     *
     * The whole reading is one transaction, and PostgreSQL aborts a transaction at its first error:
     * every statement after it fails with 25P02 until the block ends. The nested transaction is
     * Laravel's savepoint, rolled back before the error reaches the translator, so every reading
     * after this one still runs.
     *
     * The type and the reference come first, in the order {@see CatalogSkip::for()} takes them: they
     * name the skip this reading records when it fails, not an object it constructs.
     *
     * @template T
     *
     * @param  callable(): list<T>  $read
     * @param  list<CatalogSkip>  $skips
     * @return list<T>
     */
    private function guarded(SchemaObjectType $type, string $reference, Connection $reader, callable $read, array &$skips): array
    {
        return DatabaseErrorTranslator::attemptBounded(
            static fn (): array => $reader->transaction(static fn (): array => $read()),
            $type,
            $reference,
            $this->session,
            $skips,
        );
    }

    /**
     * Every partition mapped to its ROOT parent, resolved recursively.
     *
     * The recursion is the point: a sub-partition's immediate parent is another partition, and a
     * user thinks in terms of the table they created. Folding onto the intermediate level would
     * produce a snapshot whose objects nobody wrote and nobody recognizes.
     *
     * @param  list<string>  $schemas
     * @return array<string, string>
     */
    private function partitionParents(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            WITH RECURSIVE tree AS (
                SELECT i.inhrelid AS child, i.inhparent AS parent
                FROM pg_inherits i
                UNION ALL
                SELECT t.child, i.inhparent
                FROM tree t
                JOIN pg_inherits i ON i.inhrelid = t.parent
            ),
            roots AS (
                SELECT DISTINCT ON (child) child, parent
                FROM tree
                WHERE parent NOT IN (SELECT inhrelid FROM pg_inherits)
            )
            SELECT cn.nspname AS child_schema, cc.relname AS child_name,
                   pn.nspname AS parent_schema, pc.relname AS parent_name
            FROM roots r
            JOIN pg_class cc ON cc.oid = r.child
            JOIN pg_namespace cn ON cn.oid = cc.relnamespace
            JOIN pg_class pc ON pc.oid = r.parent
            JOIN pg_namespace pn ON pn.oid = pc.relnamespace
            WHERE cc.relispartition
              AND cn.nspname = ANY (?)
            SQL, [$this->arrayLiteral($schemas)]);

        $parents = [];

        foreach ($rows as $row) {
            $child = $this->canonicalizer->qualified($this->str($row, 'child_schema'), $this->str($row, 'child_name'));
            $parents[$child] = $this->canonicalizer->qualified($this->str($row, 'parent_schema'), $this->str($row, 'parent_name'));
        }

        return $parents;
    }

    /**
     * The schemas a reading covers when the request names none: the application's REAL
     * `search_path`, resolved rather than assumed to be `public`, and read from what the session
     * recorded before it pinned its own path to `pg_catalog` ({@see ApplicationSearchPath}).
     *
     * That assumption is the one that makes an audit miss a project's own tables — a
     * multi-tenant or module-per-schema application keeps almost nothing in `public`.
     *
     * @return list<string>
     */
    private function defaultSchemas(Connection $reader): array
    {
        $rows = $this->rows(
            $reader,
            'SELECT nspname FROM pg_namespace WHERE nspname = ANY ('.ApplicationSearchPath::explicit().') ORDER BY nspname',
            [],
        );

        return array_map(fn (array $row): string => $this->str($row, 'nspname'), $rows);
    }

    /**
     * The schemas `"$user"` on the path finds for another role, left out of a default scope that
     * resolved it as the reading role.
     *
     * PostgreSQL resolves `"$user"` to the schema named after the role of each session. A reading
     * that runs as an account of its own, the one the audit-role page recommends, resolves it to
     * that account's schema, usually none, so the schema the application's role reaches that way is
     * not on the path it reads, and `USAGE` on it does not change that. Measured on PostgreSQL 18.0
     * with `"$user", public`: the application's role resolved its own schema and `public`, an
     * account with `USAGE` on that schema resolved `public` alone.
     *
     * Named only where that is what happened: the path names `"$user"`, the reading role has no
     * schema of its own, and a schema named after another role lies outside the scope. A reading
     * that runs as the application's own role finds its schema in scope and names nothing.
     *
     * @param  list<string>  $scope
     * @return list<CatalogSkip>
     */
    private function schemasTheUserEntryLeftOut(Connection $reader, array $scope): array
    {
        $rows = $this->rows(
            $reader,
            'SELECT n.nspname, current_user AS reader FROM pg_namespace n'
            .' JOIN pg_roles r ON r.rolname = n.nspname'
            .' WHERE '.ApplicationSearchPath::namesTheUser()
            .' AND NOT EXISTS (SELECT 1 FROM pg_namespace own WHERE own.nspname = current_user)'
            .' AND n.nspname <> ALL (?)'
            .' ORDER BY n.nspname',
            [$this->arrayLiteral($scope)],
        );

        return array_map(
            fn (array $row): CatalogSkip => CatalogSkip::for(
                SchemaObjectType::Schema,
                $this->str($row, 'nspname'),
                SkipReason::ExcludedByConfig,
                sprintf(
                    'outside the default scope: the search_path names "$user", which this reading resolves as its own role %s, '
                    .'and this is the schema it finds for the role %s; name it in sqlens.catalog.schemas to read it, '
                    .'because USAGE on it does not put it on the reading role\'s path',
                    $this->str($row, 'reader'),
                    $this->str($row, 'nspname'),
                ),
            ),
            $rows,
        );
    }

    /**
     * Every schema this database actually has — the list a typo is checked against.
     *
     * Read from `pg_namespace` rather than `information_schema.schemata`, which shows only the
     * schemas the current role can access: a scope check built on it would report a schema that
     * exists as "does not exist" the moment the reader runs under a least-privileged role, which is
     * exactly the role it is meant to run under.
     *
     * @return list<string>
     */
    private function existingSchemas(Connection $reader): array
    {
        return array_map(
            fn (array $row): string => $this->str($row, 'nspname'),
            $this->rows($reader, 'SELECT nspname FROM pg_namespace ORDER BY nspname', []),
        );
    }

    /** The server's banner, verbatim — the build a report has to be able to name. */
    private function rawServerVersion(Connection $reader): string
    {
        return $this->str($this->rows($reader, 'SHOW server_version', [])[0] ?? [], 'server_version');
    }

    /**
     * The version a rule branches on, read from this session.
     *
     * `server_version_num` rather than the banner: it is the integer PostgreSQL itself compares on,
     * so a build suffix (`18.2 (Debian 18.2-1.pgdg120+1)`) cannot turn into a parse failure.
     */
    private function resolvedServerVersion(Connection $reader): ResolvedServerVersion
    {
        $row = $this->rows($reader, "SELECT pg_catalog.current_setting('server_version_num') AS v", [])[0] ?? [];
        $num = (int) $this->str($row, 'v');

        return ResolvedServerVersion::detected(ServerVersion::of(intdiv($num, 10000), $num % 10000, 0, 'pgsql'));
    }

    /**
     * Every relation in scope, with the two facts read() places it by: whether an extension owns
     * it, and whether it is a partition of something.
     *
     * @param  list<string>  $schemas
     * @return list<array<string, scalar|null>>
     */
    private function relations(Connection $reader, array $schemas): array
    {
        return $this->rows($reader, <<<SQL
            SELECT n.nspname            AS schema,
                   c.relname            AS name,
                   c.relkind            AS relkind,
                   c.relpersistence     AS persistence,
                   c.relispartition     AS is_partition,
                   -- The table's comment, and NULL when it has none. Nullable on purpose: a table
                   -- with an empty comment and a table with no comment are different states, and a
                   -- rule about missing documentation has to be able to tell them apart.
                   pg_catalog.obj_description(c.oid, 'pg_class') AS comment,
                   COALESCE((
                       SELECT e.extname FROM pg_depend d
                       JOIN pg_extension e ON e.oid = d.refobjid
                       WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
                       LIMIT 1
                   ), '')              AS owning_extension,
                   -- Whether somebody switched autovacuum OFF for this table, read out of the
                   -- storage parameters rather than guessed from behavior. Three states, and the
                   -- empty string is the third: a table with no such parameter is running under the
                   -- cluster's setting, which is not the same as one that carries `true`, and a rule
                   -- must not read "nobody said" as "somebody said yes".
                   COALESCE((
                       SELECT o.option_value FROM pg_catalog.pg_options_to_table(c.reloptions) o
                       WHERE o.option_name = 'autovacuum_enabled'
                       LIMIT 1
                   ), '')              AS autovacuum_enabled,
                   -- The sequence that fills the key and where it stops. A schema fact rather than a
                   -- reading of its position: a serial column widened to bigint keeps a sequence AS
                   -- integer, measured on PostgreSQL 18, and only the sequence's maximum says so.
                   ks.sequence_schema  AS key_sequence_schema,
                   ks.sequence_name    AS key_sequence_name,
                   ks.sequence_max     AS key_sequence_max
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            {$this->keySequenceJoin()}
            WHERE n.nspname = ANY (?)
              -- Filtered here rather than after the fact, and the reason is not performance:
              -- pg_class also holds one relation per INDEX and one TOAST table per table with a
              -- large column. Without this, a perfectly readable schema produced dozens of
              -- "unmapped relation kind" skips and reported itself PARTIAL — found the first time
              -- the reader met a real database, which is what that test is for.
              AND c.relkind IN ({$this->readableRelkinds()})
            ORDER BY n.nspname, c.relname
            SQL, [$this->arrayLiteral($schemas)]);
    }

    /**
     * The relkinds the reader can actually turn into objects, as a quoted SQL list.
     *
     * Derived from the mapping rather than written out beside it. The two spellings drifting apart
     * is not hypothetical: a kind added to the SQL and not to the map would arrive with nothing to
     * become, and a kind added to the map and not to the SQL would be a mapping the query can never
     * reach. Derived, neither is expressible.
     */
    private function readableRelkinds(): string
    {
        // The foreign table is in the query and not in the map on purpose: it is read in order to be
        // skipped by name, which is the one case where "no mapping" is the answer rather than a gap.
        $kinds = [...array_keys(self::RELATION_KINDS), 'f'];

        return implode(', ', array_map(static fn (string $kind): string => "'".$kind."'", $kinds));
    }

    /**
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function columns(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT n.nspname                                    AS schema,
                   c.relname                                    AS relation,
                   a.attname                                    AS name,
                   pg_catalog.format_type(a.atttypid, a.atttypmod)         AS raw_type,
                   a.attnotnull                                 AS not_null,
                   pg_catalog.pg_get_expr(d.adbin, d.adrelid)              AS default_expression,
                   a.attidentity                                AS identity,
                   a.attgenerated                               AS generated,
                   co.collname                                  AS collation,
                   -- Read separately from the table's, because they answer different questions and a
                   -- project may require one without the other.
                   pg_catalog.col_description(a.attrelid, a.attnum)        AS comment,
                   -- The half of `serial` that no type name reveals. `serial` is a MACRO, not a
                   -- type: it expands to a column, a sequence, a default, and an AUTO dependency
                   -- tying the sequence's lifetime to the column's. `format_type` reports `bigint`
                   -- either way, so the dependency is the only place the construction is written
                   -- down. Matched on `refobjsubid` — the COLUMN, not the table — because a
                   -- sequence owned by a sibling column while this one merely defaults from it is
                   -- an ordinary shared-sequence schema, and a table-level match would call it
                   -- serial. `deptype = 'a'` is what separates it from an identity column, whose
                   -- sequence hangs off the same column as an INTERNAL ('i') dependency.
                   (SELECT s.relname
                      FROM pg_depend dep
                      JOIN pg_class s ON s.oid = dep.objid AND s.relkind = 'S'
                     WHERE dep.classid = 'pg_class'::regclass
                       AND dep.refclassid = 'pg_class'::regclass
                       AND dep.refobjid = a.attrelid
                       AND dep.refobjsubid = a.attnum
                       AND dep.deptype = 'a'
                     LIMIT 1)                                   AS owned_sequence
            FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            LEFT JOIN pg_collation co ON co.oid = a.attcollation AND co.collname <> 'default'
            WHERE n.nspname = ANY (?)
              AND a.attnum > 0
              AND NOT a.attisdropped
              AND c.relkind IN ('r', 'p', 'v', 'm')
            ORDER BY n.nspname, c.relname, a.attnum
            SQL, [$this->arrayLiteral($schemas)]);

        return array_map(function (array $row): SchemaObject {
            $relation = $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));
            $type = $this->canonicalizer->type($this->str($row, 'raw_type'));

            return new SchemaObject(
                SchemaObjectType::Column,
                $relation.'.'.$this->canonicalizer->name($this->str($row, 'name')),
                $relation,
                [
                    'type' => $type->name,
                    'raw_type' => $type->raw,
                    'not_null' => $this->bool($row, 'not_null'),
                    'default' => $this->canonicalizer->defaultExpression($this->nullableStr($row, 'default_expression')),
                    // `a` is ALWAYS, `d` is BY DEFAULT, '' is neither — the distinction a rule about
                    // identity columns needs, and one `information_schema` flattens.
                    'identity' => $this->str($row, 'identity'),
                    'generated' => $this->str($row, 'generated'),
                    'collation' => $this->canonicalizer->collation($this->nullableStr($row, 'collation')),
                    'comment' => $this->nullableStr($row, 'comment'),
                    // Null means the catalog says no sequence is tied to this column's lifetime —
                    // a fact, not an absence of one. `pg_depend` is readable without any privilege
                    // on the table (measured on 18.4 with a role holding only USAGE on the schema),
                    // so a column read that succeeded read this too.
                    'owned_sequence' => $this->ownedSequence($row),
                ],
                $this->subjectContext,
            );
        }, $rows);
    }

    /**
     * The sequence that fills a table's primary key, and its maximum, as table attributes.
     *
     * Both null when no sequence fills the key, when the key spans more than one column, or when the
     * table has none. `primary_key_sequence_max` is the sequence's own MAXVALUE, which can stop below
     * what the key column holds.
     *
     * @param  array<string, scalar|null>  $row
     * @return array{primary_key_sequence: string|null, primary_key_sequence_max: int|null}
     */
    private function keySequence(array $row): array
    {
        $name = $this->nullableStr($row, 'key_sequence_name');
        $max = $row['key_sequence_max'] ?? null;

        return [
            'primary_key_sequence' => $name === null || $name === ''
                ? null
                : $this->canonicalizer->qualified($this->str($row, 'key_sequence_schema'), $name),
            'primary_key_sequence_max' => is_numeric($max) ? (int) $max : null,
        ];
    }

    /**
     * The sequence whose lifetime this column owns, canonicalized — or null when there is none.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function ownedSequence(array $row): ?string
    {
        $sequence = $this->nullableStr($row, 'owned_sequence');

        return $sequence === null || $sequence === ''
            ? null
            : $this->canonicalizer->name($sequence);
    }

    /**
     * A server-computed day count, or null when the server had nothing to compute it from.
     *
     * Narrowed rather than cast: a non-numeric value here would mean the query returned something
     * this reader does not understand, and turning that into `0` would say "the window is brand
     * new" — the one answer that makes a rule report nothing while looking like it checked.
     *
     * @param  mixed  $value  a column of the catalog row, as the driver hands it over
     */
    private function wholeDays(mixed $value): ?int
    {
        return is_numeric($value) ? (int) $value : null;
    }

    /**
     * How often each index has been read, and since when the server has been counting.
     *
     * Two facts from two views, and the second one decides whether the first means anything.
     * `pg_stat_user_indexes.idx_scan` is a counter; `pg_stat_database.stats_reset` says when it
     * started. Measured on 18.4: on a cluster nobody has reset, `stats_reset` comes back NULL — the
     * ordinary state, and the one where a zero count says nothing at all.
     *
     * Read through the session like every other query here, so it inherits the same timeouts and
     * the same read-only promise. A failure is a named unavailability rather than an exception: a
     * managed instance that hides the statistics views must not make the whole audit fall over, and
     * must not look like a database whose indexes are all unused either.
     */
    public function indexUsage(CatalogRequest $request): IndexUsageReading
    {
        return $this->session->read(function (Connection $reader) use ($request): IndexUsageReading {
            try {
                // The SCOPE resolution is inside the try as well, and that placement was a defect
                // until a test caught it: those two queries read the catalog too, and a failure
                // there escaped the accessor and took the whole audit down — over a set of counters
                // that were never essential to it.
                $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
                    ->apply($this->defaultSchemas($reader), $this->existingSchemas($reader));

                $rows = $this->rows($reader, <<<'SQL'
                    SELECT schemaname AS schema, indexrelname AS name, idx_scan AS scans
                    FROM pg_stat_user_indexes
                    WHERE schemaname = ANY (?)
                    ORDER BY schemaname, indexrelname
                    SQL, [$this->arrayLiteral($schemas)]);

                // The window's age is computed by the SERVER, in the same statement that reads its
                // start. A second clock in PHP could disagree with the one that stamped the reset
                // by more than the threshold a rule compares against — and whole DAYS rather than
                // an instant so two audits on one day still produce byte-identical output.
                //
                // Whether the counters count at all comes from the same statement: a server that hands
                // new connections track_counts = off leaves every counter where it was, measured on
                // PostgreSQL 18, and its value is the one a new connection gets rather than this
                // session's own. A role without pg_read_all_settings still sees this row.
                $reset = $this->rows($reader, <<<'SQL'
                    SELECT stats_reset::text AS reset_at,
                           CASE WHEN stats_reset IS NULL THEN NULL
                                ELSE pg_catalog.FLOOR(EXTRACT(EPOCH FROM (pg_catalog.now() - stats_reset)) / 86400)::int
                           END AS window_days,
                           (SELECT s.reset_val FROM pg_catalog.pg_settings s WHERE s.name = 'track_counts') AS track_counts
                    FROM pg_stat_database WHERE datname = pg_catalog.current_database()
                    SQL, []);

                // The updates each table took over the same window, and how many were HOT: an update
                // that changed no indexed column and found room on its page writes no index entry.
                // A non-summarizing index on a column every update writes makes that impossible.
                $updates = $this->rows($reader, <<<'SQL'
                    SELECT schemaname AS schema, relname AS name, n_tup_upd AS updates, n_tup_hot_upd AS hot
                    FROM pg_stat_all_tables
                    WHERE schemaname = ANY (?)
                    ORDER BY schemaname, relname
                    SQL, [$this->arrayLiteral($schemas)]);
            } catch (Throwable) {
                // Named, never swallowed as an empty reading. A role that cannot see the statistics
                // views and a database whose indexes are genuinely unused produce the same empty
                // list, and only one of them is a finding.
                return IndexUsageReading::unavailable();
            }

            $scans = [];

            foreach ($rows as $row) {
                $scans[$this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'))]
                    = (int) ($row['scans'] ?? 0);
            }

            $tableUpdates = [];

            foreach ($updates as $row) {
                $tableUpdates[$this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'))] = [
                    'updates' => (int) ($row['updates'] ?? 0),
                    'hot' => (int) ($row['hot'] ?? 0),
                ];
            }

            $resetAt = $this->nullableStr($reset[0] ?? [], 'reset_at');

            return new IndexUsageReading(
                $scans,
                $resetAt === '' ? null : $resetAt,
                $this->wholeDays($reset[0]['window_days'] ?? null),
                // Only an explicit off stops the counting. A value the reading could not see leaves
                // the counters judged as before rather than every index undetermined.
                counting: strcasecmp($this->nullableStr($reset[0] ?? [], 'track_counts') ?? 'on', 'off') !== 0,
                tableUpdates: $tableUpdates,
            );
        });
    }

    /**
     * How far the sequence behind each primary key that can run out has got.
     *
     * ## Which sequence, found without a name
     *
     * {@see self::keySequenceJoin()}, the lookup the catalog reading uses as well, so the two cannot
     * disagree about which sequence feeds a key.
     *
     * ## Only the keys that can run out, and the keys a narrower column points at
     *
     * A row is read when the key column is a `smallint` or an `integer`, or when the sequence stops
     * below the `bigint` ceiling. Measured on PostgreSQL 18: a `serial` column widened with `ALTER
     * COLUMN ... TYPE bigint` keeps a sequence `AS integer`, and the insert after 2,147,483,647 fails
     * with "reached maximum value of sequence"; an identity column widens its sequence with it.
     *
     * A `bigint` key on a `bigint` sequence cannot run out itself, and is read only when a
     * single-column foreign key of `smallint` or `integer` references it: that column runs out when
     * the parent's sequence passes its ceiling, and the parent's position is the only place that
     * says when. Any other such key is left out, so no lock is taken for it.
     *
     * ## The position, and the lock it costs
     *
     * `pg_sequence_last_value()` answers NULL both for a sequence that has never handed out a value
     * and for a role that holds neither SELECT nor USAGE on it, which is where `pg_monitor` stands
     * (measured on 18). `has_sequence_privilege()` is read beside it and keeps the two apart. The
     * call takes ROW EXCLUSIVE on the sequence until the transaction ends, measured, the lock every
     * `nextval()` takes, and the CASE leaves a sequence the role may not read untouched. A lock that
     * is not granted within the session's timeout makes the reading unavailable rather than the
     * audit fail.
     */
    public function keyCounters(CatalogRequest $request): KeyCounterReading
    {
        return $this->session->read(function (Connection $reader) use ($request): KeyCounterReading {
            try {
                $schemas = new SchemaScope($request->schemas, self::SYSTEM_SCHEMAS)
                    ->apply($this->defaultSchemas($reader), $this->existingSchemas($reader));

                $rows = $this->rows($reader, <<<SQL
                    SELECT n.nspname         AS schema,
                           c.relname         AS name,
                           ks.sequence_schema,
                           ks.sequence_name,
                           ks.sequence_max,
                           pg_catalog.has_sequence_privilege(ks.sequence_oid, 'SELECT,USAGE') AS readable,
                           CASE WHEN pg_catalog.has_sequence_privilege(ks.sequence_oid, 'SELECT,USAGE')
                                THEN pg_catalog.pg_sequence_last_value(ks.sequence_oid)
                           END               AS last_value
                    FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    {$this->keySequenceJoin()}
                    WHERE n.nspname = ANY (?)
                      AND c.relkind IN ('r', 'p')
                      AND ks.sequence_oid IS NOT NULL
                      AND (ks.key_type IN ('pg_catalog.int2'::pg_catalog.regtype, 'pg_catalog.int4'::pg_catalog.regtype)
                           OR ks.sequence_max < 9223372036854775807
                           OR EXISTS (
                               SELECT 1
                                 FROM pg_catalog.pg_constraint fk
                                 JOIN pg_catalog.pg_attribute fa
                                   ON fa.attrelid = fk.conrelid AND fa.attnum = fk.conkey[1]
                                WHERE fk.contype = 'f'
                                  AND fk.confrelid = c.oid
                                  AND pg_catalog.array_length(fk.conkey, 1) = 1
                                  AND fk.confkey[1] = ks.key_attnum
                                  AND fa.atttypid IN ('pg_catalog.int2'::pg_catalog.regtype, 'pg_catalog.int4'::pg_catalog.regtype)))
                    ORDER BY n.nspname, c.relname
                    SQL, [$this->arrayLiteral($schemas)]);
            } catch (Throwable $failure) {
                return KeyCounterReading::unavailable(new CompositeCredentialRedactor()->redact($failure->getMessage()));
            }

            $counters = [];

            foreach ($rows as $row) {
                $sequence = $this->canonicalizer->qualified($this->str($row, 'sequence_schema'), $this->str($row, 'sequence_name'));
                $last = $row['last_value'] ?? null;
                $max = $row['sequence_max'] ?? null;

                $counters[$this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'))] = new KeyCounter(
                    $sequence,
                    match (true) {
                        ! $this->bool($row, 'readable') => KeyCounterState::Withheld,
                        is_numeric($last) => KeyCounterState::Read,
                        default => KeyCounterState::Unused,
                    },
                    $this->bool($row, 'readable') && is_numeric($last) ? (int) $last : null,
                    is_numeric($max) ? (int) $max : null,
                );
            }

            return new KeyCounterReading($counters);
        });
    }

    /**
     * The sequence that fills the single-column primary key of the relation aliased `c`, as `ks`.
     *
     * One definition for both readings that need it: the catalog reading records which sequence it is
     * and where it stops, and {@see self::keyCounters()} reads how far it has got. Two copies of this
     * lookup would be free to disagree about which sequence feeds a key.
     *
     * Found by object id through `pg_depend`: the AUTO dependency `serial` and `OWNED BY` record, the
     * INTERNAL one an identity column records, and failing both the dependency a `DEFAULT nextval(...)`
     * records on the sequence it calls. `pg_get_serial_sequence()` would find the first two by name,
     * and a name lookup in a schema the role holds no USAGE on is an error, which inside one
     * transaction would end the whole reading. Nothing here takes a lock on the sequence.
     */
    private function keySequenceJoin(): string
    {
        return <<<'SQL'
            LEFT JOIN LATERAL (
                SELECT s.oid         AS sequence_oid,
                       sn.nspname    AS sequence_schema,
                       s.relname     AS sequence_name,
                       sq.seqmax     AS sequence_max,
                       a.atttypid    AS key_type,
                       a.attnum      AS key_attnum
                  FROM pg_catalog.pg_index i
                  JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                  JOIN LATERAL (
                      SELECT q.sequence_oid
                        FROM (
                              SELECT d.objid AS sequence_oid, 0 AS preference
                                FROM pg_catalog.pg_depend d
                               WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
                                 AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
                                 AND d.refobjid = i.indrelid
                                 AND d.refobjsubid = i.indkey[0]
                                 AND d.deptype IN ('a', 'i')
                              UNION ALL
                              SELECT d.refobjid, 1
                                FROM pg_catalog.pg_attrdef ad
                                JOIN pg_catalog.pg_depend d
                                  ON d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass
                                 AND d.objid = ad.oid
                                 AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
                               WHERE ad.adrelid = i.indrelid
                                 AND ad.adnum = i.indkey[0]
                             ) q
                        JOIN pg_catalog.pg_class qs ON qs.oid = q.sequence_oid AND qs.relkind = 'S'
                       ORDER BY q.preference
                       LIMIT 1
                  ) k ON true
                  JOIN pg_catalog.pg_class s ON s.oid = k.sequence_oid
                  JOIN pg_catalog.pg_namespace sn ON sn.oid = s.relnamespace
                  JOIN pg_catalog.pg_sequence sq ON sq.seqrelid = s.oid
                 WHERE i.indrelid = c.oid
                   AND i.indisprimary
                   AND i.indnkeyatts = 1
                 LIMIT 1
            ) ks ON c.relkind IN ('r', 'p')
            SQL;
    }

    /**
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function indexes(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL_WRAP'
            WITH builds AS MATERIALIZED (
                -- The index builds running in this database, read once for the whole reading.
                -- Without pg_read_all_stats the view still lists another role's build, with its
                -- relation hidden: measured on PostgreSQL 18, such a row carries a NULL relid and
                -- still names its database.
                --
                -- A build on a TOAST table counts for the table it belongs to: REINDEX TABLE
                -- CONCURRENTLY rebuilds the indexes of both in one run, and the view names one of
                -- the two tables at a time. A hidden relation joins nothing and stays NULL. The
                -- indexes below need no such step, because SYSTEM_SCHEMAS keeps pg_toast, and every
                -- index of a TOAST table with it, out of the reading.
                SELECT COALESCE(owning.oid, p.relid) AS relid
                  FROM pg_catalog.pg_stat_progress_create_index p
                  LEFT JOIN pg_catalog.pg_class owning ON owning.reltoastrelid = p.relid
                 WHERE p.datid = (SELECT d.oid FROM pg_catalog.pg_database d
                                   WHERE d.datname = pg_catalog.current_database())
            )
            SELECT n.nspname                              AS schema,
                   t.relname                              AS relation,
                   i.relname                              AS name,
                   am.amname                              AS method,
                   x.indisunique                          AS is_unique,
                   x.indisprimary                         AS is_primary,
                   x.indisvalid                           AS is_valid,
                   -- Whether writes reach the index. Measured on PostgreSQL 18: the remains of a
                   -- concurrent build that failed while building are not ready, and stay at zero
                   -- bytes through every later insert; an invalid index that is ready grows with
                   -- each one.
                   x.indisready                           AS is_ready,
                   -- Whether a build is running on this index's table. An invalid index is
                   -- expected while its build runs, and the match is by table because a running
                   -- REINDEX CONCURRENTLY reports the index it replaces, not the transient one that
                   -- is invalid meanwhile. `unverifiable` is a build in this database whose
                   -- relation this session may not see.
                   CASE
                       WHEN EXISTS (SELECT 1 FROM builds b WHERE b.relid = x.indrelid) THEN 'running'
                       WHEN EXISTS (SELECT 1 FROM builds b WHERE b.relid IS NULL) THEN 'unverifiable'
                       ELSE 'none'
                   END                                    AS build_state,
                   -- Whether this unique index counts two NULLs as the same value. Measured on
                   -- 18.4, and it is the difference between a constraint that holds and one that
                   -- does not: under the default (NULLS DISTINCT) three rows sharing every other
                   -- column, each with a NULL in one member, all coexist under a UNIQUE index. A
                   -- rule that could not read this flag would either stay silent about that, or
                   -- report the schema that already applied NULLS NOT DISTINCT — punishing exactly
                   -- the author who fixed it.
                   x.indnullsnotdistinct                  AS nulls_not_distinct,
                   -- Whether the index carries an INCLUDE payload. Measured, and it decides a
                   -- redundancy verdict outright: `(a) INCLUDE (b)` and `(a)` report the same key
                   -- columns, because indnkeyatts deliberately excludes the payload. Without this
                   -- flag a redundancy rule would tell somebody to drop the index that carries the
                   -- payload, in favor of the one that does not.
                   (x.indnatts > x.indnkeyatts)           AS has_include,
                   pg_catalog.pg_get_expr(x.indpred, x.indrelid)     AS predicate,
                   -- An expression index indexes pg_catalog.lower(email), not email. Read as the expression
                   -- itself rather than as a flag: a reader told only "this is an expression" can
                   -- say nothing useful about it, and the text is what a finding has to quote.
                   pg_catalog.pg_get_expr(x.indexprs, x.indrelid)     AS expression,
                   -- Only the NON-default classes. text_pattern_ops serves LIKE 'foo%' and the
                   -- default class does not, so two indexes on one column with different classes
                   -- are two different indexes. Measured: a GIN index over an array reports none,
                   -- because array_ops IS gin's default — the signal stays orthogonal to the method.
                   (SELECT pg_catalog.string_agg(o.opcname, ', ' ORDER BY o.opcname)
                      FROM pg_catalog.unnest(x.indclass::oid[]) c
                      JOIN pg_opclass o ON o.oid = c
                     WHERE NOT o.opcdefault)             AS operator_classes,
                   -- The KEY columns, in order, without the INCLUDE payload — measured:
                   -- indnkeyatts excludes it while indnatts does not, and an INCLUDE column
                   -- covers no lookup, so counting it would make a foreign key look indexed
                   -- when it is not. pg_catalog.pg_get_indexdef() per position yields the expression for
                   -- an expression index, which is why it is used instead of reading attnames.
                   (SELECT pg_catalog.string_agg(pg_catalog.pg_get_indexdef(x.indexrelid, n, true), ', ' ORDER BY n)
                      FROM pg_catalog.generate_series(1, x.indnkeyatts) AS n) AS key_columns,
                   pg_catalog.pg_get_indexdef(x.indexrelid)          AS definition
            FROM pg_index x
            JOIN pg_class i ON i.oid = x.indexrelid
            JOIN pg_class t ON t.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            JOIN pg_am am ON am.oid = i.relam
            WHERE n.nspname = ANY (?)
            ORDER BY n.nspname, t.relname, i.relname
            SQL_WRAP, [$this->arrayLiteral($schemas)]);

        return array_map(function (array $row): SchemaObject {
            $relation = $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));

            return new SchemaObject(
                SchemaObjectType::Index,
                $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name')),
                $relation,
                [
                    'method' => $this->str($row, 'method'),
                    'unique' => $this->bool($row, 'is_unique'),
                    'primary' => $this->bool($row, 'is_primary'),
                    // The corpse a canceled CREATE INDEX CONCURRENTLY leaves: present, named, and
                    // used by nothing. It is carried here because the deploy suite's after-care is
                    // built on it — and because `information_schema` cannot express it at all.
                    'valid' => $this->bool($row, 'is_valid'),
                    // False for the remains of a concurrent build that failed before writes
                    // reached it, which no INSERT or UPDATE maintains.
                    'ready' => $this->bool($row, 'is_ready'),
                    // `running`, `unverifiable` or `none`, for every index: whether a build is
                    // running on its table, may be running unseen, or is not running.
                    'build_state' => $this->str($row, 'build_state'),
                    // Read for every index, not only the unique ones. A flag that appears on some
                    // objects and not others cannot be relied on to be there when it matters, and
                    // a rule would have to know which absence means what.
                    'nulls_not_distinct' => $this->bool($row, 'nulls_not_distinct'),
                    'has_include' => $this->bool($row, 'has_include'),
                    'key_columns' => $this->str($row, 'key_columns'),
                    'predicate' => $this->nullableStr($row, 'predicate'),
                    'expression' => $this->nullableStr($row, 'expression'),
                    'operator_classes' => $this->nullableStr($row, 'operator_classes'),
                    'definition' => $this->str($row, 'definition'),
                ],
                $this->subjectContext,
            );
        }, $rows);
    }

    /**
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function constraints(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL_WRAP'
        SELECT n.nspname                        AS schema,
               t.relname                        AS relation,
               k.conname                        AS name,
               k.contype                        AS contype,
               k.convalidated                   AS validated,
               k.confupdtype                    AS on_update,
               k.confdeltype                    AS on_delete,
               -- The constraint's own columns, in the order it declares them. A foreign
               -- key is covered only by an index whose LEFT PREFIX is this list, so the
               -- order is the fact and not a detail.
               (SELECT pg_catalog.string_agg(a.attname, ', ' ORDER BY c.ord)
                  FROM pg_catalog.unnest(k.conkey) WITH ORDINALITY AS c(attnum, ord)
                  JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = c.attnum)
                                                AS key_columns,
               -- The far end of a foreign key, which PostgreSQL records and this reader did
               -- not. Without it every cross-table question about a key -- do the two sides
               -- share a type, a collation, an encoding -- is unaskable on this engine, and
               -- `TableMembers` said so in its own docblock: "the PostgreSQL reader records no
               -- referenced table on a constraint, so no edge is described there".
               --
               -- NULL for every constraint that is not a foreign key, which is the honest shape:
               -- a check constraint references nothing, and an empty string would read as a
               -- reference that could not be resolved.
               CASE WHEN k.contype = 'f'
                    THEN (SELECT rn.nspname || '.' || rt.relname
                            FROM pg_class rt
                            JOIN pg_namespace rn ON rn.oid = rt.relnamespace
                           WHERE rt.oid = k.confrelid)
               END                              AS referenced_table,
               -- Ordered by POSITION, not by name: a composite key pairs its own column 0 with
               -- the referenced column 0, and a name-ordered list would pair the wrong ends the
               -- moment the two tables spell their columns differently.
               CASE WHEN k.contype = 'f'
                    THEN (SELECT pg_catalog.string_agg(ra.attname, ', ' ORDER BY rc.ord)
                            FROM pg_catalog.unnest(k.confkey) WITH ORDINALITY AS rc(attnum, ord)
                            JOIN pg_attribute ra ON ra.attrelid = k.confrelid AND ra.attnum = rc.attnum)
               END                              AS referenced_columns,
               pg_catalog.pg_get_constraintdef(k.oid)      AS definition
        FROM pg_constraint k
        JOIN pg_class t ON t.oid = k.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = ANY (?)
        ORDER BY n.nspname, t.relname, k.conname
        SQL_WRAP, [$this->arrayLiteral($schemas)]);

        return array_map(function (array $row): SchemaObject {
            $relation = $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'relation'));

            return new SchemaObject(
                SchemaObjectType::Constraint,
                $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name')),
                $relation,
                [
                    // f = foreign key, c = check, p = primary key, u = unique, x = exclusion.
                    'contype' => $this->str($row, 'contype'),
                    'key_columns' => $this->str($row, 'key_columns'),
                    // Not VALID: the constraint exists and the existing rows were never checked
                    // against it. A fact `information_schema` does not carry, and the whole point of
                    // the ADD CONSTRAINT … NOT VALID pattern this package recommends.
                    'validated' => $this->bool($row, 'validated'),
                    // Normalized to the SQL words both engines' rules read. pg_constraint
                    // stores a single letter; MySQL stores the words. A rule that had to know which
                    // is exactly the coupling this layer removes.
                    'on_update' => ReferentialAction::read($this->str($row, 'on_update'))->value,
                    'on_delete' => ReferentialAction::read($this->str($row, 'on_delete'))->value,
                    // Both nullable, and read as such: a non-foreign-key constraint references
                    // nothing, and `null` is the answer to "what does it point at" rather than an
                    // empty reference. `TableMembers` distinguishes the two, and a rule reading an
                    // empty string as a resolved edge would compare a column against nothing.
                    'referenced_relation' => $this->referencedRelation($row),
                    'referenced_columns' => $this->nullableStr($row, 'referenced_columns'),
                    'definition' => $this->str($row, 'definition'),
                ],
                $this->subjectContext,
            );
        }, $rows);
    }

    /**
     * The referenced table of a foreign key, spelled the way every other name in this reader is.
     *
     * The query returns `schema.table` already joined, because `confrelid::regclass` would spell it
     * according to the SESSION's `search_path` — a name that changes with the connection is exactly
     * what the canonicalization layer exists to prevent. Split and re-qualified here so it goes
     * through the same canonicalizer as the constraint's own name, rather than being trusted as a
     * string the server happened to build.
     *
     * @param  array<string, bool|float|int|string|null>  $row
     */
    private function referencedRelation(array $row): ?string
    {
        $raw = $this->nullableStr($row, 'referenced_table');

        if ($raw === null || $raw === '') {
            return null;
        }

        $parts = explode('.', $raw, 2);

        return count($parts) === 2
            ? $this->canonicalizer->qualified($parts[0], $parts[1])
            : $raw;
    }

    /**
     * User-defined types: domains and enums.
     *
     * Enums matter here more than they look: adding a value to one is the irreversible change a
     * level-4 rule reports, and the audit side needs to see which enums a database actually has.
     *
     * @param  list<string>  $schemas
     * @param  list<CatalogSkip>  $skips  appended to for every type an extension owns
     * @return list<SchemaObject>
     */
    private function types(Connection $reader, array $schemas, ExtensionOwnershipFilter $extensions, array &$skips): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT n.nspname     AS schema,
                   t.typname     AS name,
                   t.typtype     AS typtype,
                   COALESCE((
                       SELECT e.extname FROM pg_depend d
                       JOIN pg_extension e ON e.oid = d.refobjid
                       WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e'
                       LIMIT 1
                   ), '')        AS owning_extension
            FROM pg_type t
            JOIN pg_namespace n ON n.oid = t.typnamespace
            WHERE n.nspname = ANY (?)
              AND t.typtype IN ('d', 'e')
            ORDER BY n.nspname, t.typname
            SQL, [$this->arrayLiteral($schemas)]);

        $types = [];

        foreach ($rows as $row) {
            $owner = $this->str($row, 'owning_extension');
            $qualified = $this->canonicalizer->qualified($this->str($row, 'schema'), $this->str($row, 'name'));

            if (! $extensions->includes($owner)) {
                $skips[] = CatalogSkip::for(SchemaObjectType::Type, $qualified, SkipReason::ExcludedByConfig, $extensions->reasonFor($owner), $owner);

                continue;
            }

            $types[] = new SchemaObject(
                SchemaObjectType::Type,
                $qualified,
                $this->canonicalizer->name($this->str($row, 'schema')),
                ['typtype' => $this->str($row, 'typtype')],
                $this->subjectContext,
                fromExtension: $owner !== '',
            );
        }

        return $types;
    }

    /**
     * The triggers on tables in scope, keyed by the table they hang on.
     *
     * ## The identity is the PAIR, and that is not a detail
     *
     * A trigger name is unique per table, not per schema. `pg_trigger` will happily hold two rows
     * named `audit_row` on two different tables, and they are two objects. Keying on the name alone
     * folds them into one whose attributes appear to change with the reading order — the shape of
     * bug that produces drift on an unchanged database, which is the failure this suite exists to
     * not have.
     *
     * ## `tgisinternal` is excluded, and it is the whole noise story here
     *
     * PostgreSQL implements every foreign key as a PAIR of internal triggers on the referencing and
     * referenced tables. They are not user objects, nobody wrote them, and their names carry an OID
     * (`RI_ConstraintTrigger_c_16234`) that CHANGES when the constraint is recreated — so a replay
     * of the same migrations produces different names for the same constraints. Reading them would
     * report drift on every foreign key of an untouched schema. The constraint itself is already
     * compared as {@see SchemaObjectType::Constraint}, so nothing is lost by leaving them out.
     *
     * ## What drifts here is the BINDING, not a body
     *
     * A PostgreSQL trigger names a function; it has no inline body. The function's body is compared
     * separately as {@see SchemaObjectType::Routine}, so what this reading has to catch is the
     * binding — when it fires, on what, and which function it calls. `pg_get_triggerdef()` renders
     * exactly that, and it is a RECONSTRUCTION rather than stored text: the server normalizes the
     * spelling, so two servers given the same migration return the same string.
     *
     * It still goes through {@see CatalogCanonicalizer::routineBody()}, for line endings and
     * trailing whitespace, because that argument is made once and applies to any definition text.
     * Using the SHARED canonicalizer rather than a second one is deliberate: two text normalizers
     * that may disagree about where a body ends are the same defect in green.
     *
     * @param  list<string>  $schemas
     * @return list<SchemaObject>
     */
    private function triggers(Connection $reader, array $schemas): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT n.nspname                        AS schema,
                   c.relname                        AS table_name,
                   t.tgname                         AS name,
                   pg_catalog.pg_get_triggerdef(t.oid)         AS definition,
                   t.tgenabled                      AS enabled
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY (?)
              AND NOT t.tgisinternal
            ORDER BY n.nspname, c.relname, t.tgname
            SQL, [$this->arrayLiteral($schemas)]);

        $triggers = [];

        foreach ($rows as $row) {
            $schema = $this->str($row, 'schema');
            $table = $this->str($row, 'table_name');

            // Table-qualified, so the two `audit_row` triggers above stay two objects. The table
            // travels in the IDENTITY rather than in the attributes for the same reason the routine
            // argument list does: moving a trigger to another table is not that trigger changing,
            // it is one object gone and another arrived.
            $qualified = $this->canonicalizer->qualified($schema, $table).'.'.$this->canonicalizer->name($this->str($row, 'name'));

            $triggers[] = new SchemaObject(
                SchemaObjectType::Trigger,
                $qualified,
                $this->canonicalizer->name($schema),
                [
                    'definition' => $this->canonicalizer->routineBody($this->str($row, 'definition')),
                    // Spelled out in the DRIVER, like the routine kind beside it: `O` means nothing
                    // to a reader of a report, and the core stays free of engine vocabulary.
                    'enabled' => match ($this->str($row, 'enabled')) {
                        'D' => 'disabled',
                        'R' => 'replica',
                        'A' => 'always',
                        default => 'origin',
                    },
                ],
                $this->subjectContext,
            );
        }

        return $triggers;
    }

    /**
     * Every function and procedure this project owns, with a body that compares.
     *
     * ## The identity carries the arguments, and it has to
     *
     * PostgreSQL allows overloading: `sqlens_fee(int)` and `sqlens_fee(numeric)` are two routines
     * with one name. Keyed on the name alone, one would shadow the other and a drift run would
     * report a difference between two objects that were never the same object.
     *
     * ## Only `f` and `p`
     *
     * `prokind` also carries `a` (aggregate) and `w` (window). Neither is something a Laravel
     * migration creates, and both arrive in bulk with extensions — they would be noise with a
     * plausible-looking name.
     *
     * ## The body goes through the SHARED canonicalizer
     *
     * `prosrc` is read rather than `pg_get_functiondef()`, and the reason is measured on PostgreSQL
     * 18.4 rather than assumed: the reconstruction normalizes the SIGNATURE and embeds the body byte
     * for byte, so it would buy the signature — which this reader already assembles from its own
     * columns — and nothing at all for the part that actually needs canonicalizing.
     *
     * Except for a body written in the SQL standard's form, `BEGIN ATOMIC … END` or `RETURN …`.
     * PostgreSQL parses that when the function is created, keeps the parse tree in `prosqlbody` and
     * leaves `prosrc` empty, measured on 18.4. Read from `prosrc`, every such function had the body
     * `''`, and two different bodies compared as the same one. For those the body is the server's
     * own rendering of the parse tree, `pg_get_function_sqlbody()`, which is the same text for the
     * same body on both sides of a comparison.
     *
     * What that canonicalization may and may not do is argued once, at
     * {@see CatalogCanonicalizer::routineBody()}, because MySQL faces the identical question and two
     * copies of that reasoning would drift apart.
     *
     * @param  list<string>  $schemas
     * @param  list<CatalogSkip>  $skips  appended to for every routine an extension owns
     * @return list<SchemaObject>
     */
    private function routines(Connection $reader, array $schemas, ExtensionOwnershipFilter $extensions, array &$skips): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT n.nspname                                  AS schema,
                   p.proname                                  AS name,
                   pg_catalog.pg_get_function_identity_arguments(p.oid)  AS arguments,
                   p.prokind                                  AS kind,
                   l.lanname                                  AS language,
                   p.provolatile                              AS volatility,
                   p.prosecdef                                AS security_definer,
                   pg_catalog.pg_get_function_result(p.oid)              AS result,
                   CASE WHEN p.prosqlbody IS NULL THEN p.prosrc
                        ELSE pg_catalog.pg_get_function_sqlbody(p.oid) END  AS body,
                   COALESCE((
                       SELECT e.extname FROM pg_depend d
                       JOIN pg_extension e ON e.oid = d.refobjid
                       WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
                       LIMIT 1
                   ), '')                                     AS owning_extension
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_language l ON l.oid = p.prolang
            WHERE n.nspname = ANY (?)
              AND p.prokind IN ('f', 'p')
            ORDER BY n.nspname, p.proname, 3
            SQL, [$this->arrayLiteral($schemas)]);

        $routines = [];

        foreach ($rows as $row) {
            $owner = $this->str($row, 'owning_extension');
            $arguments = $this->str($row, 'arguments');
            $schema = $this->str($row, 'schema');

            // The argument list belongs to the IDENTITY rather than to the attributes: two overloads
            // are two objects, and an attribute would make them one object that keeps changing.
            $qualified = $this->canonicalizer->qualified($schema, $this->str($row, 'name')).'('.$arguments.')';

            if (! $extensions->includes($owner)) {
                $skips[] = CatalogSkip::for(SchemaObjectType::Routine, $qualified, SkipReason::ExcludedByConfig, $extensions->reasonFor($owner), $owner);

                continue;
            }

            $routines[] = new SchemaObject(
                SchemaObjectType::Routine,
                $qualified,
                $this->canonicalizer->name($schema),
                [
                    // Spelled out in the DRIVER, like the collation provider beside it: the core
                    // stays free of engine vocabulary, and `f` means nothing to a reader of a report.
                    'routine_kind' => $this->str($row, 'kind') === 'p' ? 'procedure' : 'function',
                    'language' => $this->str($row, 'language'),
                    'volatility' => match ($this->str($row, 'volatility')) {
                        'i' => 'immutable',
                        's' => 'stable',
                        default => 'volatile',
                    },
                    'security_definer' => $this->bool($row, 'security_definer'),
                    'result' => $this->str($row, 'result'),
                    'body' => $this->canonicalizer->routineBody($this->str($row, 'body')),
                ],
                $this->subjectContext,
                fromExtension: $owner !== '',
            );
        }

        return $routines;
    }

    /**
     * The collations whose recorded version can be compared against the installed one.
     *
     * Two sources, one subject type. The DATABASE's own collation lives on `pg_database` and is the
     * one almost every index in an ordinary schema is actually built on; every other collation lives
     * on `pg_collation`. A rule asking "has this drifted" asks the same question of both, so
     * splitting them into two types would be the same rule twice.
     *
     * From `pg_catalog` only the collations something depends on are read. That schema is where
     * `initdb` puts the operating system's and ICU's collations, and `COLLATE "de-DE-x-icu"` is the
     * usual way to pick a language, so excluding it with the other system schemas left exactly those
     * indexes unchecked. Reading all of it would report on the thousand-odd collations nobody uses.
     * A dependency on a pinned collation (`default`, `C`, `POSIX`, the builtin ones) is not recorded
     * in `pg_depend`, so those stay out as well; the database row covers the default one.
     *
     * The two version functions are not interchangeable, and the difference is not cosmetic:
     * `pg_database_collation_actual_version()` takes a database oid and
     * `pg_collation_actual_version()` takes a collation oid. Measured on PostgreSQL 18, handing the
     * second a database oid answers `ERROR: collation with OID … does not exist` — and would answer
     * the wrong collation's version silently if some collation happened to carry that oid. One
     * function per source, named at the source.
     *
     * @return list<SchemaObject>
     */
    private function collations(Connection $reader): array
    {
        $rows = $this->rows($reader, <<<'SQL'
            SELECT 'database'                                              AS scope,
                   d.datname                                               AS name,
                   ''                                                      AS schema,
                   d.datlocprovider                                        AS provider,
                   d.datcollate                                            AS locale,
                   COALESCE(d.datcollversion, '')                          AS recorded,
                   COALESCE(pg_catalog.pg_database_collation_actual_version(d.oid), '') AS actual
            FROM pg_database d
            WHERE d.datname = pg_catalog.current_database()
            UNION ALL
            SELECT 'object'                                                AS scope,
                   c.collname                                              AS name,
                   n.nspname                                               AS schema,
                   c.collprovider                                          AS provider,
                   c.collcollate                                           AS locale,
                   COALESCE(c.collversion, '')                             AS recorded,
                   COALESCE(pg_catalog.pg_collation_actual_version(c.oid), '')        AS actual
            FROM pg_collation c
            JOIN pg_namespace n ON n.oid = c.collnamespace
            WHERE n.nspname <> ALL (?)
               OR (n.nspname = 'pg_catalog' AND EXISTS (
                      SELECT 1 FROM pg_depend dep
                      WHERE dep.refclassid = 'pg_collation'::regclass AND dep.refobjid = c.oid))
            ORDER BY 1, 3, 2
            SQL, [$this->arrayLiteral(self::SYSTEM_SCHEMAS)]);

        $collations = [];

        foreach ($rows as $row) {
            $scope = $this->str($row, 'scope');
            $schema = $this->str($row, 'schema');
            $name = $this->str($row, 'name');

            $collations[] = new SchemaObject(
                SchemaObjectType::Collation,
                $schema === '' ? $name : $this->canonicalizer->qualified($schema, $name),
                $schema === '' ? null : $this->canonicalizer->name($schema),
                [
                    'collation_scope' => $scope,
                    // Mapped from PostgreSQL's single-character code in the DRIVER, not the rule:
                    // the core stays free of engine vocabulary. Its own class rather than a match
                    // inlined here, because inlined it is testable only through whatever providers
                    // the developer's machine happens to have — and this one has exactly one.
                    'provider' => CollationProvider::forCode($this->str($row, 'provider')),
                    'locale' => $this->str($row, 'locale'),
                    // Empty string means the server reported none. Preserved as '' rather than
                    // folded to null so the rule can tell "no version" from "no such column".
                    'recorded_version' => $this->str($row, 'recorded'),
                    'actual_version' => $this->str($row, 'actual'),
                ],
                $this->subjectContext,
            );
        }

        return $collations;
    }

    /**
     * Run one catalog query and return its rows as typed arrays.
     *
     * The conversion is here rather than at each call site because `select()` is typed as returning
     * a plain array of `stdClass`, and reading a property off one is a hole a static analyzer
     * cannot see through. One place that narrows it means every mapper below reads values it can
     * prove the shape of.
     *
     * @param  list<string>  $bindings
     * @return list<array<string, scalar|null>>
     */
    #[RawSql(reason: 'pg_catalog SQL with a variable-length IN (...). The template is the package own constant text and the schema names travel as bindings')]
    private function rows(Connection $reader, string $sql, array $bindings): array
    {
        $rows = [];

        foreach ($reader->select($sql, $bindings) as $row) {
            $narrowed = [];

            foreach ((array) $row as $key => $value) {
                // A catalog column is a scalar or null. Anything else — a resource, an object from
                // a driver that returns one — is narrowed to null rather than cast, because a
                // stringified resource would be a value nobody can act on wearing the shape of one.
                $narrowed[(string) $key] = is_scalar($value) ? $value : null;
            }

            $rows[] = $narrowed;
        }

        return $rows;
    }

    /**
     * A required string column.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function str(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * An optional string column — null and the empty string are kept apart, because "no predicate"
     * and "an empty predicate" are different facts about an index.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function nullableStr(array $row, string $key): ?string
    {
        $value = $row[$key] ?? null;

        return is_scalar($value) ? (string) $value : null;
    }

    /**
     * A boolean column. PostgreSQL hands `t`/`f` through some drivers and a real bool through
     * others, so both are read rather than one being assumed.
     *
     * @param  array<string, scalar|null>  $row
     */
    private function bool(array $row, string $key): bool
    {
        $value = $row[$key] ?? null;

        return in_array($value, [true, 't', 1, '1'], true);
    }

    /**
     * A PostgreSQL array literal for a schema list.
     *
     * Bound as one parameter rather than expanded into a placeholder per schema: the query text is
     * then the same whatever the scope is, which is what lets the server reuse a plan and what keeps
     * the query COUNT fixed. The names are catalog identifiers, and a quote inside one is doubled
     * rather than trusted.
     *
     * @param  list<string>  $schemas
     */
    private function arrayLiteral(array $schemas): string
    {
        return '{'.implode(',', array_map(
            static fn (string $schema): string => '"'.str_replace(['\\', '"'], ['\\\\', '\\"'], $schema).'"',
            $schemas,
        )).'}';
    }

    /** Whether a throwable was this reader's own budget firing rather than a fault in the catalog. */
    public function isOwnTimeout(Throwable $error): bool
    {
        return $this->session->isOwnTimeout($error);
    }
}
