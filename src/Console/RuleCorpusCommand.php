<?php

declare(strict_types=1);

namespace Pushery\SQLens\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Date;
use Pushery\SQLens\Contracts\Captor;
use Pushery\SQLens\Drivers\Capture\DriverCaptorFactory;
use Pushery\SQLens\Drivers\DriverRegistry;
use Pushery\SQLens\Generation\ShippedRuleMetadata;
use Pushery\SQLens\Reporting\Suppression\DestructiveOptInSuppressionSource;
use Pushery\SQLens\RuleCorpus\CaseJudge;
use Pushery\SQLens\RuleCorpus\ExampleCapture;
use Pushery\SQLens\RuleCorpus\RuleCorpus;
use Pushery\SQLens\RuleCorpus\RuleCorpusBuilder;
use Pushery\SQLens\Rules\RuleExamples;
use RuntimeException;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Formatter\OutputFormatter;

/**
 * Rewrites the rule corpus from the rule register, the rule examples and the rules the drivers ship.
 *
 * The examples are captured the way a lint run captures a migration, on a connection of the
 * corpus's engine that is never opened, with the clock set to the corpus's day so an example that
 * reads the time writes the same statement on every run.
 */
#[AsCommand(name: 'sqlens:rule-corpus')]
final class RuleCorpusCommand extends Command
{
    /** The connection the examples are captured on. Pretend mode compiles offline, so it is never opened. */
    public const string CONNECTION = 'sqlens-rule-corpus';

    protected $signature = 'sqlens:rule-corpus
        {--path= : Write the corpus to this file instead of the one the package ships}';

    protected $description = 'Rewrite the language-neutral rule corpus from the rule register and its examples (development only)';

    public function handle(DriverCaptorFactory $factory, Repository $config, Filesystem $files): int
    {
        $option = $this->option('path');
        $path = is_string($option) && $option !== '' ? $option : RuleCorpus::path();

        if (! is_dir(dirname($path))) {
            $this->components->error(OutputFormatter::escape(sprintf('The directory of %s does not exist.', $path)));

            return self::FAILURE;
        }

        $registry = ShippedRuleMetadata::shipped();
        $driverRules = [];

        foreach (['mysql', 'pgsql'] as $key) {
            $driverRules[$key] = [];

            foreach (new DriverRegistry()->resolve($key)?->rules() ?? [] as $rule) {
                $driverRules[$key][] = $rule->id();
            }
        }

        $config->set('database.connections.'.self::CONNECTION, [
            'driver' => RuleCorpus::DRIVER,
            'host' => '127.0.0.1',
            'port' => 1,
            'database' => 'sqlens_rule_corpus',
            'username' => 'sqlens_rule_corpus',
            'password' => '',
        ]);

        $lint = [];

        foreach ($registry as $id => $row) {
            $suites = $row['suites'] ?? [];

            if (is_array($suites) && in_array(RuleCorpus::SUITE, $suites, true)) {
                $lint[] = $id;
            }
        }

        $captor = $factory->pretend(self::CONNECTION, RuleCorpus::SERVER_VERSION);
        $captor = $captor instanceof Captor ? $captor : throw new RuntimeException(sprintf('No capture chain could be built for %s.', RuleCorpus::DRIVER));
        $judge = CaseJudge::of($factory, RuleCorpus::DRIVER, RuleCorpus::SERVER_VERSION, RuleCorpus::PROFILE, RuleCorpus::TODAY, array_values(array_intersect($driverRules[RuleCorpus::DRIVER], $lint)));

        $scratch = $this->laravel->storagePath('framework/sqlens-rule-corpus-'.bin2hex(random_bytes(6)));
        $files->ensureDirectoryExists($scratch);
        $clock = Date::getTestNow();
        Date::setTestNow(Date::parse(RuleCorpus::TODAY.' 00:00:00', 'UTC'));

        try {
            $body = new RuleCorpusBuilder(new ExampleCapture($captor, $scratch, self::CONNECTION)->capture(...), $judge->judge(...))->build(
                $registry,
                RuleExamples::bundled(),
                $driverRules,
                RuleCorpus::SUITE,
                RuleCorpus::DRIVER,
                DestructiveOptInSuppressionSource::FAMILY,
            );
        } finally {
            Date::setTestNow($clock);
            $files->deleteDirectory($scratch);
        }

        $written = RuleCorpus::write($path, $body);

        $this->components->info(OutputFormatter::escape(sprintf(
            $written ? 'Wrote the rule corpus to %s: %d cases, %d exceptions.' : 'The rule corpus at %s is current: %d cases, %d exceptions.',
            $path,
            count($body['cases']),
            count($body['exceptions']),
        )));

        return self::SUCCESS;
    }
}
