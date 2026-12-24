<?php

/**
 * Inane: Acl
 *
 * Access control lists.
 *
 * $Id: fatal: No names found, cannot describe anything.$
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
 * A role and the roles it inherits from.
 *
 * @version fatal: No names found, cannot describe anything.
 */
final readonly class Role {
    /**
     * Create role
     *
     * @param string   $name    role name
     * @param string[] $parents names of the inherited roles
     */
    public function __construct(
        public string $name,
        public array $parents = [],
    ) {
    }
}
