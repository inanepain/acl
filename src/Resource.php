<?php

/**
 * Inane: Acl
 *
 * Access control lists.
 *
 * $Id$
 *
 * $Date$
 *
 * PHP version 8.5
 *
 * @package  inanepain\acl
 * @category acl
 *
 * @license  UNLICENSE
 * @license  https://unlicense.org/UNLICENSE UNLICENSE
 */

declare(strict_types=1);

namespace Inane\Acl;

/**
 * A resource and its optional parent resource.
 *
 * @version $Version$
 */
final readonly class Resource {
    /**
     * Create resource
     *
     * @param string      $name   resource name
     * @param string|null $parent parent resource name
     */
    public function __construct(
        public string $name,
        public ?string $parent = null,
    ) {
    }
}
