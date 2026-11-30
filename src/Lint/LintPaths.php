<?php

declare(strict_types=1);

namespace Pushery\SQLens\Lint;

use Illuminate\Contracts\Config\Repository;

/**
 * The migration paths `sqlens:lint` and `sqlens:baseline` hand to their run.
 *
 * Paths given with `--path` win. Without them, the configured `sqlens.lint_paths` go to the run as
 * named paths, so the runner reads them as it reads `--path`: a list somebody chose, read in full.
 * With neither, null leaves the runner on its own order, `migration_paths` and then the application's
 * registered paths.
 *
 * Only these two commands ask this class. The deploy checks and the MCP tools run through the same
 * runner with their own paths, which keeps a path only the lint commands read out of the pending set
 * a deploy check counts against the database it deploys to.
 */
final readonly class LintPaths
{
    public function __construct(
        private Repository $config,
    ) {}

    /**
     * Read leniently, as the runner reads `migration_paths`: the config validator owns a malformed
     * value and reports it, so a bad entry never throws in the middle of a run. An empty list means
     * "not set".
     *
     * @param  list<string>  $named  the paths given with `--path`
     * @return list<string>|null
     */
    public function for(array $named): ?array
    {
        if ($named !== []) {
            return $named;
        }

        $configured = $this->config->get('sqlens.lint_paths');

        if (! is_array($configured)) {
            return null;
        }

        $paths = array_values(array_filter($configured, is_string(...)));

        return $paths === [] ? null : $paths;
    }
}
