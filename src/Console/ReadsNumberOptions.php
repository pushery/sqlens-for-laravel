<?php

declare(strict_types=1);

namespace Pushery\SQLens\Console;

/**
 * An option that takes a number, read alike from a shell and from PHP.
 *
 * A shell hands each value over as text. `Artisan::call()`, `Artisan::queue()` and a command that calls
 * another one hand it over in the type the caller wrote it in, and a caller writes a level as the integer
 * 4. A reader that knows only text takes that for "not given" and runs with the configured value, and the
 * result looks like the run that was asked for.
 */
trait ReadsNumberOptions
{
    /**
     * The value as text, or null when the option was not given.
     *
     * An integer reads as its digits. Every other type reads as its own name, which no option takes for a
     * number, so the command refuses the value and names what arrived. That includes a float: 8.10 is 8.1
     * by the time it arrives here, and a version is read exactly or not at all.
     *
     * @param  mixed  $given  What the console passes on. For a call from PHP that is whatever the caller wrote.
     */
    private function numberOption(mixed $given): ?string
    {
        return match (true) {
            $given === null, $given === '' => null,
            is_string($given) => $given,
            is_int($given) => (string) $given,
            default => get_debug_type($given),
        };
    }
}
