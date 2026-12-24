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
 * Type of access rule.
 *
 * @version fatal: No names found, cannot describe anything.
 */
enum RuleType: string {
    case Allow = 'allow';
    case Deny = 'deny';
}
