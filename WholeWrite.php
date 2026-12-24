<?php

namespace dokuwiki\plugin\security;

/**
 * Writes that happen completely or not at all, also on a full disk
 *
 * There, fwrite() writes what still fits and returns how much that was, without any other sign:
 * half an audit entry that the next one would be glued to, or a state file that was emptied for
 * content that never came. The caller holds the lock on the file.
 *
 * @license MIT
 */
class WholeWrite
{
    /**
     * Add to the end of a file; what didn't fit completely is taken off again
     *
     * @param resource $fh opened for appending
     * @param string $text
     * @return bool false if it could not be written: the file is as it was
     */
    public static function append($fh, string $text): bool
    {
        $size = max(0, fstat($fh)['size'] ?? 0);
        if (self::put($fh, $text)) return true;
        ftruncate($fh, $size);
        return false;
    }

    /**
     * Put new content in place of the old
     *
     * The new is written over the old, and only then is the rest cut off: the space the old content
     * took is still the file's, so the old can be put back.
     *
     * @param resource $fh opened for reading and writing
     * @param string $new
     * @param string $old the file's content now
     * @return bool false if it could not be written: the file has the old content
     */
    public static function replace($fh, string $new, string $old): bool
    {
        rewind($fh);
        $whole = self::put($fh, $new);
        if (!$whole) {
            rewind($fh);
            self::put($fh, $old);
        }
        ftruncate($fh, strlen($whole ? $new : $old));
        return $whole;
    }

    /**
     * @param resource $fh
     */
    protected static function put($fh, string $text): bool
    {
        return @fwrite($fh, $text) === strlen($text) && @fflush($fh);
    }
}
