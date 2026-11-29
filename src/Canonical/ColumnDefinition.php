<?php

declare(strict_types=1);

namespace Pushery\SQLens\Canonical;

use Pushery\SQLens\Catalog\Canonical\CanonicalType;

/**
 * One column a migration statement DEFINES, with the type it defines it as.
 *
 * ## Why this is not the same thing as `keyColumns`
 *
 * {@see MigrationStatementDigest::$keyColumns} is an ordered list of names — an index's key
 * columns, a foreign key's referencing columns — and it exists for the left-prefix question.
 * This says what a column is, which is the question every type rule asks and which no lint run
 * could ask before: the column list a `CREATE TABLE` writes never reached the digest at all, so
 * a rule needing a column type was structurally audit-only. Not because that was the right
 * answer — the migration that introduces a wrong type is the cheapest moment to fix it — but
 * because the question could not be put.
 *
 * ## The type goes through the same normalizer the catalog uses
 *
 * {@see CanonicalType::fromRaw()}, the one the catalog reader calls on `format_type()`'s answer.
 * That is not tidiness: a lint verdict and an audit verdict about the same column must not be
 * able to differ, and two normalizers are two answers. It already speaks both vocabularies —
 * `bigserial` and `bigint` land on the same name, so do `varchar` and `character varying` — which
 * is why there is no mapping table here and must never be one.
 *
 * ## Null is "could not be read", never "has none"
 *
 * Every column has a type. A definition whose type this layer could not make sense of arrives
 * with a null one and is still PRESENT, because the two are different answers for a rule: an
 * absent column is one a rule stays silent about, and an unread type is one it must report as
 * undetermined. Dropping the column would collapse the second into the first, which is the
 * silent direction.
 */
final readonly class ColumnDefinition
{
    public function __construct(
        /** The column's own name, as the statement spells it. */
        public string $name,
        /** What it is, or null where the type could not be read. */
        public ?CanonicalType $type = null,
        /**
         * The size the type was written with, `(255)` or `(8,2)` without its spaces, or null when it
         * was written without one.
         *
         * Kept beside the type rather than in it, so the canonical name a rule compares on stays the
         * one the catalog reader gives the same column. A rule that asks whether two columns of one
         * sized type are the same, `varchar(255)` against `varchar(50)`, reads both.
         */
        public ?string $size = null,
        /**
         * Whether the column may hold NULL, as its own modifiers declare it, or null when they were
         * not read.
         *
         * False for `NOT NULL` and for an inline `PRIMARY KEY`, true otherwise, because a column
         * without either takes NULL on both engines. A table-level `PRIMARY KEY (…)` is a member of
         * its own and is not read here, so a column it names still reads as nullable when its own
         * definition says nothing.
         */
        public ?bool $nullable = null,
        /**
         * Whether a row that leaves the column out still gets a value, or null when the modifiers
         * were not read.
         *
         * True for a `DEFAULT` other than `DEFAULT NULL`, for a generated or identity column, for
         * MySQL's `AUTO_INCREMENT` and for PostgreSQL's `serial` types, whose sequence is the
         * default. A rule asking whether an `INSERT` of a release that does not know the column
         * still succeeds reads this.
         */
        public ?bool $hasDefault = null,
    ) {}

    /** Whether the type could be read at all. */
    public function typed(): bool
    {
        return $this->type instanceof CanonicalType;
    }

    /**
     * Whether this column is of the given canonical type.
     *
     * False for an unread type, and a caller that needs to tell "no" from "cannot say" asks
     * {@see self::typed()} first. Named rather than left to `->type?->is()` so the null case has
     * one meaning at every call site instead of whichever the caller happened to write.
     */
    public function isOfType(string $canonicalName): bool
    {
        return $this->type?->is($canonicalName) ?? false;
    }
}
