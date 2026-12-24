<?php

namespace dokuwiki\plugin\security\test;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\security\Check\Files;
use dokuwiki\plugin\security\Integrity;

/**
 * The files group of the check, looking at the files and release version it is told to
 */
class TestableFiles extends Files
{
    /**
     * @param list<string> $sensitive the files to look at
     * @param string|null $version the installed release (null: a development checkout)
     */
    public function __construct(PluginInterface $plugin, protected array $sensitive, protected ?string $version)
    {
        parent::__construct($plugin);
    }

    protected function sensitiveFiles(): array
    {
        return $this->sensitive;
    }

    protected function integrity(): Integrity
    {
        return new class ($this->version) extends Integrity {
            public function __construct(protected ?string $fake)
            {
            }

            public function version(): ?string
            {
                return $this->fake;
            }

            public function run(): array
            {
                return [
                    'version' => '2099-01-01a', 'time' => time(), 'checked' => 12,
                    'modified' => ['a', 'b'], 'missing' => ['c'], 'unexpected' => ['d', 'e', 'f'],
                ];
            }
        };
    }

    public function canWrite(string $dir): bool
    {
        return self::canWriteIn($dir);
    }

    public function parent(): string
    {
        return $this->closestOpenParent();
    }

    public function openByMode(): bool
    {
        return $this->wikiOpenByMode();
    }
}
