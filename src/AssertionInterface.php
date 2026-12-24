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
 * A condition checked when a rule is matched.
 *
 * @version fatal: No names found, cannot describe anything.
 */
interface AssertionInterface {
    /**
     * Test whether the rule applies
     *
     * @param Acl                  $acl       the access control list being queried
     * @param string               $role      queried role
     * @param string|null          $resource  queried resource
     * @param string               $privilege queried privilege
     * @param array<string, mixed> $context   data supplied with the query
     *
     * @return bool true if the rule applies
     */
    public function assert(Acl $acl, string $role, ?string $resource, string $privilege, array $context): bool;
}
