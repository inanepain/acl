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

use Closure;

/**
 * An allow or deny rule, `null` matches anything.
 *
 * @version $Version$
 */
final readonly class Rule {
    /**
     * Create rule
     *
     * @param RuleType                                 $type      allow or deny
     * @param string|null                              $role      role name
     * @param string|null                              $resource  resource name
     * @param string|null                              $privilege privilege name
     * @param string|Closure|AssertionInterface|null   $assertion condition or the name of a registered one
     */
    public function __construct(
        public RuleType $type,
        public ?string $role = null,
        public ?string $resource = null,
        public ?string $privilege = null,
        public string|Closure|AssertionInterface|null $assertion = null,
    ) {
    }
}
