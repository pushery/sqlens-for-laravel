<?php

declare(strict_types=1);

namespace Pushery\SQLens\Rules;

use Pushery\SQLens\Contracts\Rule;

/**
 * A marker a rule adds when the severity of its findings is decided per finding rather than fixed for the rule.
 *
 * {@see Rule::severity()} is one value for the whole rule. A rule that tells a strong signal
 * from a weak one, or a support window that has ended from one that is about to, answers there with the higher of
 * its severities, and each finding carries its own. The rule registry reads the marker and says, in
 * `severity_derived`, that the severity it lists is not the severity of every finding.
 *
 * A marker rather than a method on the contract: the findings already carry their severity, and the registry only
 * needs to know that it varies.
 */
interface DerivesSeverity {}
