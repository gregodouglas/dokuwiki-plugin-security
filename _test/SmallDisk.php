<?php

namespace dokuwiki\plugin\security\test;

/**
 * Files on a disk with room for $room bytes in all: a stream wrapper, as "smalldisk://name"
 *
 * A write that doesn't fit writes what does, as a real disk's does.
 */
class SmallDisk
{
    /** @var resource|null set by PHP */
    public $context;

    public static int $room = 0;
    /** @var array<string, string> */
    public static array $files = [];

    private string $name = '';
    private int $at = 0;
    private bool $append = false;

    public static function insert(int $room): void
    {
        self::$room = $room;
        self::$files = [];
        if (!in_array('smalldisk', stream_get_wrappers(), true)) stream_wrapper_register('smalldisk', self::class);
    }

    public static function remove(): void
    {
        if (in_array('smalldisk', stream_get_wrappers(), true)) stream_wrapper_unregister('smalldisk');
    }

    // phpcs:disable PSR1.Methods.CamelCapsMethodName.NotCamelCaps -- PHP names them

    public function stream_open(string $path, string $mode): bool
    {
        $this->name = substr($path, strlen('smalldisk://'));
        $this->append = $mode[0] === 'a';
        self::$files[$this->name] ??= '';
        return true;
    }

    public function stream_read(int $count): string
    {
        $read = substr(self::$files[$this->name], $this->at, $count);
        $this->at += strlen($read);
        return $read;
    }

    public function stream_write(string $data): int
    {
        $file = self::$files[$this->name];
        if ($this->append) $this->at = strlen($file);
        $used = array_sum(array_map(strlen(...), self::$files));
        $inside = strlen($file) - $this->at; // writing over what is there needs no room
        $data = substr($data, 0, $inside + max(0, self::$room - $used));
        self::$files[$this->name] = substr_replace($file, $data, $this->at, strlen($data));
        $this->at += strlen($data);
        return strlen($data);
    }

    public function stream_truncate(int $size): bool
    {
        self::$files[$this->name] = substr(self::$files[$this->name], 0, $size);
        return true;
    }

    public function stream_seek(int $offset, int $whence): bool
    {
        $from = [SEEK_SET => 0, SEEK_CUR => $this->at, SEEK_END => strlen(self::$files[$this->name])][$whence];
        $this->at = $from + $offset;
        return true;
    }

    public function stream_tell(): int
    {
        return $this->at;
    }

    public function stream_eof(): bool
    {
        return $this->at >= strlen(self::$files[$this->name]);
    }

    /** @return array{size: int} */
    public function stream_stat(): array
    {
        return ['size' => strlen(self::$files[$this->name])];
    }

    public function stream_flush(): bool
    {
        return true;
    }
}
