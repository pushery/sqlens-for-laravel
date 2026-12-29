<?php

declare(strict_types=1);

namespace Pushery\SQLens\Capture;

use Pushery\SQLens\Findings\UndeterminedReason;

/**
 * The substitutor could not produce one complete statement.
 *
 * It exists so "I could not render this" can never come back as a string that
 * merely looks finished. A guessed rendering would be read by every downstream
 * rule as the statement the database will actually see — and it would be wrong
 * in a way nothing further down could detect.
 */
final readonly class SubstitutionFailure
{
    /**
     * @param  string  $detail  what failed, written to continue the finding's "In this run, …" sentence
     */
    public function __construct(
        public UndeterminedReason $reason,
        public string $detail,
    ) {}

    /** A binding whose type has no faithful literal form. */
    public static function unrepresentable(string $type, int $position): self
    {
        return new self(
            UndeterminedReason::BindingNotRendered,
            sprintf('binding %d (%s) has no faithful SQL literal form', $position, $type),
        );
    }

    /** The statement's placeholders and the bindings do not line up. */
    public static function countMismatch(int $placeholders, int $bindings): self
    {
        return new self(
            UndeterminedReason::BindingNotRendered,
            sprintf(
                'a statement has %d placeholder(s) but %d binding(s), and SQLens does not guess which belongs where',
                $placeholders,
                $bindings,
            ),
        );
    }

    /**
     * A binding whose placeholder the server does not read, although it reads a later one. PDO sends the
     * values beside the statement there, as Laravel sets it up, and the server cannot tell the type of this one.
     */
    public static function bindingNeverRead(int $position): self
    {
        return new self(
            UndeterminedReason::BindingNotRendered,
            sprintf(
                'the placeholder of binding %d stands in what the server reads as a comment or a literal, and the server refuses such a statement',
                $position,
            ),
        );
    }
}
