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

use BackedEnum;
use Closure;
use Inane\Stdlib\Converters\Arrayable;
use Inane\Stdlib\Exception\InvalidArgumentException;
use Inane\Stdlib\Exception\RuntimeException;

use function array_diff;
use function array_diff_key;
use function array_filter;
use function array_flip;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function count;
use function implode;
use function in_array;
use function is_array;
use function is_int;
use function is_string;

/**
 * Access control list
 *
 * Access is denied unless a rule allows it. The first matching rule wins,
 * searching in this order:
 *
 * 1. resource: the queried one, its ancestors, any resource
 * 2. role: the queried one, its parents by distance, any role
 * 3. privilege: the queried one, any privilege
 *
 * Between roles at the same distance, deny beats allow.
 *
 * @version fatal: No names found, cannot describe anything.
 */
class Acl implements Arrayable {
    /**
     * Internal key for "any", names can never be empty
     */
    private const string ANY = '';

    private const array CONFIG_KEYS = ['privileges', 'roles', 'resources', 'rules'];

    private const array RULE_KEYS = ['type', 'role', 'resource', 'privilege', 'assertion'];

    /**
     * @var array<string, Role>
     */
    private array $roles = [];

    /**
     * @var array<string, Resource>
     */
    private array $resources = [];

    /**
     * @var array<string, true>
     */
    private array $privileges = [];

    /**
     * Rules indexed by resource, role and privilege
     *
     * @var array<string, array<string, array<string, Rule>>>
     */
    private array $rules = [];

    /**
     * @var array<string, Closure|AssertionInterface>
     */
    private array $assertions = [];

    /**
     * Create an access control list from an array
     *
     * @param array<string, mixed>                      $config     privileges, roles, resources and rules
     * @param array<string, Closure|AssertionInterface> $assertions assertions referenced by the rules
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public static function fromArray(array $config, array $assertions = []): static {
        $unknown = array_diff(array_keys($config), self::CONFIG_KEYS);
        if ($unknown !== []) throw new InvalidArgumentException('Unknown configuration key: ' . implode(', ', $unknown));

        foreach ($config as $key => $value)
            if (!is_array($value)) throw new InvalidArgumentException("Configuration key `$key` must be an array");

        $acl = new static();

        foreach ($assertions as $name => $assertion) $acl->addAssertion((string)$name, $assertion);

        foreach ($config['privileges'] ?? [] as $privilege) $acl->addPrivilege(self::name($privilege));

        $roles = [];
        foreach ($config['roles'] ?? [] as $name => $parents) {
            if (!is_array($parents)) throw new InvalidArgumentException("Parents of role `$name` must be an array");
            $roles[$name] = array_map(self::name(...), $parents);
        }
        self::addInOrder($roles, $acl->addRole(...));

        $resources = [];
        foreach ($config['resources'] ?? [] as $name => $parent)
            $resources[$name] = $parent === null ? [] : [self::name($parent)];
        self::addInOrder($resources, static fn(string $name, array $parents) => $acl->addResource($name, $parents[0] ?? null));

        foreach ($config['rules'] ?? [] as $rule) $acl->addRuleFromArray($rule);

        return $acl;
    }

    /**
     * Add a role
     *
     * @param string|BackedEnum            $name    role name
     * @param array<int, string|BackedEnum> $parents existing roles to inherit from
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function addRole(string|BackedEnum $name, array $parents = []): static {
        $name = self::name($name);
        if (isset($this->roles[$name])) throw new InvalidArgumentException("Role already exists: $name");

        $parents = array_values(array_unique(array_map($this->requireRole(...), $parents)));
        $this->roles[$name] = new Role($name, $parents);

        return $this;
    }

    /**
     * Check if a role exists
     *
     * @param string|BackedEnum $name role name
     *
     * @return bool
     *
     * @throws InvalidArgumentException
     */
    public function hasRole(string|BackedEnum $name): bool {
        return isset($this->roles[self::name($name)]);
    }

    /**
     * Get a role
     *
     * @param string|BackedEnum $name role name
     *
     * @return Role
     *
     * @throws InvalidArgumentException
     */
    public function getRole(string|BackedEnum $name): Role {
        return $this->roles[$this->requireRole($name)];
    }

    /**
     * Get all roles
     *
     * @return Role[]
     */
    public function getRoles(): array {
        return array_values($this->roles);
    }

    /**
     * Remove a role and its rules
     *
     * @param string|BackedEnum $name role name
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function removeRole(string|BackedEnum $name): static {
        $name = $this->requireRole($name);
        unset($this->roles[$name]);

        foreach ($this->roles as $key => $role)
            if (in_array($name, $role->parents, true))
                $this->roles[$key] = new Role($role->name, array_values(array_diff($role->parents, [$name])));

        foreach (array_keys($this->rules) as $resource) unset($this->rules[$resource][$name]);

        return $this;
    }

    /**
     * Check if a role inherits from another, directly or indirectly
     *
     * @param string|BackedEnum $role     role name
     * @param string|BackedEnum $ancestor ancestor role name
     *
     * @return bool
     *
     * @throws InvalidArgumentException
     */
    public function inheritsRole(string|BackedEnum $role, string|BackedEnum $ancestor): bool {
        $levels = $this->roleLevels($this->requireRole($role));
        $ancestor = $this->requireRole($ancestor);

        foreach ($levels as $distance => $names)
            if ($distance > 0 && in_array($ancestor, $names, true)) return true;

        return false;
    }

    /**
     * Add a resource
     *
     * @param string|BackedEnum      $name   resource name
     * @param string|BackedEnum|null $parent existing parent resource
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function addResource(string|BackedEnum $name, string|BackedEnum|null $parent = null): static {
        $name = self::name($name);
        if (isset($this->resources[$name])) throw new InvalidArgumentException("Resource already exists: $name");

        $this->resources[$name] = new Resource($name, $parent === null ? null : $this->requireResource($parent));

        return $this;
    }

    /**
     * Check if a resource exists
     *
     * @param string|BackedEnum $name resource name
     *
     * @return bool
     *
     * @throws InvalidArgumentException
     */
    public function hasResource(string|BackedEnum $name): bool {
        return isset($this->resources[self::name($name)]);
    }

    /**
     * Get a resource
     *
     * @param string|BackedEnum $name resource name
     *
     * @return Resource
     *
     * @throws InvalidArgumentException
     */
    public function getResource(string|BackedEnum $name): Resource {
        return $this->resources[$this->requireResource($name)];
    }

    /**
     * Get all resources
     *
     * @return Resource[]
     */
    public function getResources(): array {
        return array_values($this->resources);
    }

    /**
     * Remove a resource, its descendants and their rules
     *
     * @param string|BackedEnum $name resource name
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function removeResource(string|BackedEnum $name): static {
        $name = $this->requireResource($name);
        $removed = array_filter(
            array_map(static fn(Resource $resource) => $resource->name, $this->resources),
            fn(string $resource) => in_array($name, $this->resourceChain($resource), true),
        );
        $removed = array_flip($removed);

        $this->resources = array_diff_key($this->resources, $removed);
        $this->rules = array_diff_key($this->rules, $removed);

        return $this;
    }

    /**
     * Add privileges
     *
     * @param string|BackedEnum ...$names privilege names
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function addPrivilege(string|BackedEnum ...$names): static {
        foreach ($names as $name) {
            $name = self::name($name);
            if (isset($this->privileges[$name])) throw new InvalidArgumentException("Privilege already exists: $name");

            $this->privileges[$name] = true;
        }

        return $this;
    }

    /**
     * Check if a privilege exists
     *
     * @param string|BackedEnum $name privilege name
     *
     * @return bool
     *
     * @throws InvalidArgumentException
     */
    public function hasPrivilege(string|BackedEnum $name): bool {
        return isset($this->privileges[self::name($name)]);
    }

    /**
     * Get all privilege names
     *
     * @return string[]
     */
    public function getPrivileges(): array {
        return array_map(strval(...), array_keys($this->privileges));
    }

    /**
     * Remove a privilege and its rules
     *
     * @param string|BackedEnum $name privilege name
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function removePrivilege(string|BackedEnum $name): static {
        $name = $this->requirePrivilege($name);
        unset($this->privileges[$name]);

        foreach ($this->rules as $resource => $roles)
            foreach (array_keys($roles) as $role) unset($this->rules[$resource][$role][$name]);

        return $this;
    }

    /**
     * Register a named assertion
     *
     * @param string                     $name      assertion name
     * @param Closure|AssertionInterface $assertion condition
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function addAssertion(string $name, Closure|AssertionInterface $assertion): static {
        $name = self::name($name);
        if (isset($this->assertions[$name])) throw new InvalidArgumentException("Assertion already exists: $name");

        $this->assertions[$name] = $assertion;

        return $this;
    }

    /**
     * Allow access, replacing any rule for the same role, resource and privilege
     *
     * @param string|BackedEnum|null                 $role      role, null for any
     * @param string|BackedEnum|null                 $resource  resource, null for any
     * @param string|BackedEnum|null                 $privilege privilege, null for any
     * @param string|Closure|AssertionInterface|null $assertion condition or the name of a registered one
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function allow(
        string|BackedEnum|null $role,
        string|BackedEnum|null $resource,
        string|BackedEnum|null $privilege,
        string|Closure|AssertionInterface|null $assertion = null,
    ): static {
        return $this->setRule(RuleType::Allow, $role, $resource, $privilege, $assertion);
    }

    /**
     * Deny access, replacing any rule for the same role, resource and privilege
     *
     * @param string|BackedEnum|null                 $role      role, null for any
     * @param string|BackedEnum|null                 $resource  resource, null for any
     * @param string|BackedEnum|null                 $privilege privilege, null for any
     * @param string|Closure|AssertionInterface|null $assertion condition or the name of a registered one
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function deny(
        string|BackedEnum|null $role,
        string|BackedEnum|null $resource,
        string|BackedEnum|null $privilege,
        string|Closure|AssertionInterface|null $assertion = null,
    ): static {
        return $this->setRule(RuleType::Deny, $role, $resource, $privilege, $assertion);
    }

    /**
     * Remove the rule set for exactly this role, resource and privilege
     *
     * @param string|BackedEnum|null $role      role, null for any
     * @param string|BackedEnum|null $resource  resource, null for any
     * @param string|BackedEnum|null $privilege privilege, null for any
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    public function removeRule(
        string|BackedEnum|null $role,
        string|BackedEnum|null $resource,
        string|BackedEnum|null $privilege,
    ): static {
        $role = $role === null ? self::ANY : $this->requireRole($role);
        $resource = $resource === null ? self::ANY : $this->requireResource($resource);
        $privilege = $privilege === null ? self::ANY : $this->requirePrivilege($privilege);

        unset($this->rules[$resource][$role][$privilege]);

        return $this;
    }

    /**
     * Get all rules
     *
     * @return Rule[]
     */
    public function getRules(): array {
        $result = [];
        foreach ($this->rules as $roles)
            foreach ($roles as $privileges)
                foreach ($privileges as $rule) $result[] = $rule;

        return $result;
    }

    /**
     * Query whether a role has a privilege on a resource
     *
     * @param string|BackedEnum      $role      role
     * @param string|BackedEnum|null $resource  resource, null for none in particular
     * @param string|BackedEnum      $privilege privilege
     * @param array<string, mixed>   $context   data passed to assertions
     *
     * @return bool
     *
     * @throws InvalidArgumentException
     */
    public function isAllowed(
        string|BackedEnum $role,
        string|BackedEnum|null $resource,
        string|BackedEnum $privilege,
        array $context = [],
    ): bool {
        $role = $this->requireRole($role);
        $resource = $resource === null ? null : $this->requireResource($resource);
        $privilege = $this->requirePrivilege($privilege);

        $resources = $resource === null ? [] : $this->resourceChain($resource);
        $resources[] = self::ANY;

        $levels = $this->roleLevels($role);
        $levels[] = [self::ANY];

        foreach ($resources as $resourceKey)
            foreach ($levels as $roleKeys)
                foreach ([$privilege, self::ANY] as $privilegeKey) {
                    $allowed = false;
                    foreach ($roleKeys as $roleKey) {
                        $rule = $this->rules[$resourceKey][$roleKey][$privilegeKey] ?? null;
                        if ($rule === null || !$this->applies($rule, $role, $resource, $privilege, $context)) continue;
                        if ($rule->type === RuleType::Deny) return false;

                        $allowed = true;
                    }
                    if ($allowed) return true;
                }

        return false;
    }

    /**
     * Get the privileges a role has on a resource
     *
     * @param string|BackedEnum      $role     role
     * @param string|BackedEnum|null $resource resource, null for none in particular
     * @param array<string, mixed>   $context  data passed to assertions
     *
     * @return string[]
     *
     * @throws InvalidArgumentException
     */
    public function getAllowedPrivileges(
        string|BackedEnum $role,
        string|BackedEnum|null $resource,
        array $context = [],
    ): array {
        $this->requireRole($role);
        if ($resource !== null) $this->requireResource($resource);

        return array_values(array_filter(
            $this->getPrivileges(),
            fn(string $privilege) => $this->isAllowed($role, $resource, $privilege, $context),
        ));
    }

    /**
     * Export as an array accepted by `fromArray`
     *
     * @return array<string, array<int|string, mixed>>
     *
     * @throws RuntimeException if a rule has an unnamed assertion
     */
    public function toArray(): array {
        $rules = [];
        foreach ($this->getRules() as $rule) {
            $data = [
                'type' => $rule->type->value,
                'role' => $rule->role,
                'resource' => $rule->resource,
                'privilege' => $rule->privilege,
            ];

            if ($rule->assertion !== null) {
                if (!is_string($rule->assertion))
                    throw new RuntimeException('Only named assertions can be exported, register it with addAssertion');

                $data['assertion'] = $rule->assertion;
            }

            $rules[] = $data;
        }

        return [
            'privileges' => $this->getPrivileges(),
            'roles' => array_map(static fn(Role $role) => $role->parents, $this->roles),
            'resources' => array_map(static fn(Resource $resource) => $resource->parent, $this->resources),
            'rules' => $rules,
        ];
    }

    /**
     * Normalise a name
     *
     * @param mixed $name string, integer or backed enum
     *
     * @return string
     *
     * @throws InvalidArgumentException
     */
    private static function name(mixed $name): string {
        if ($name instanceof BackedEnum) $name = $name->value;
        if (is_int($name)) $name = (string)$name;
        if (!is_string($name) || $name === self::ANY)
            throw new InvalidArgumentException('A name must be a non-empty string or backed enum');

        return $name;
    }

    /**
     * Add items so that every parent is added before its children
     *
     * @param array<int|string, string[]>      $items parent names indexed by item name
     * @param Closure(string, string[]): mixed $add   adds one item
     *
     * @return void
     *
     * @throws InvalidArgumentException
     */
    private static function addInOrder(array $items, Closure $add): void {
        $done = [];
        $visiting = [];

        $visit = static function (string $name) use (&$visit, &$done, &$visiting, $items, $add): void {
            if (isset($done[$name])) return;
            if (isset($visiting[$name])) throw new InvalidArgumentException("Circular inheritance at: $name");
            if (!array_key_exists($name, $items)) throw new InvalidArgumentException("Unknown parent: $name");

            $visiting[$name] = true;
            foreach ($items[$name] as $parent) $visit($parent);
            unset($visiting[$name]);

            $add($name, $items[$name]);
            $done[$name] = true;
        };

        foreach (array_keys($items) as $name) $visit((string)$name);
    }

    /**
     * Add one rule from its array form
     *
     * @param mixed $rule rule data
     *
     * @return void
     *
     * @throws InvalidArgumentException
     */
    private function addRuleFromArray(mixed $rule): void {
        if (!is_array($rule)) throw new InvalidArgumentException('A rule must be an array');

        $unknown = array_diff(array_keys($rule), self::RULE_KEYS);
        if ($unknown !== []) throw new InvalidArgumentException('Unknown rule key: ' . implode(', ', $unknown));

        foreach (['type', 'role', 'resource', 'privilege'] as $key)
            if (!array_key_exists($key, $rule)) throw new InvalidArgumentException("Missing rule key: $key");

        $type = is_string($rule['type']) ? RuleType::tryFrom($rule['type']) : null;
        if ($type === null) throw new InvalidArgumentException('Rule type must be `allow` or `deny`');

        $assertion = $rule['assertion'] ?? null;

        $this->setRule(
            $type,
            $rule['role'] === null ? null : self::name($rule['role']),
            $rule['resource'] === null ? null : self::name($rule['resource']),
            $rule['privilege'] === null ? null : self::name($rule['privilege']),
            $assertion === null ? null : self::name($assertion),
        );
    }

    /**
     * Store a rule
     *
     * @param RuleType                               $type      allow or deny
     * @param string|BackedEnum|null                 $role      role
     * @param string|BackedEnum|null                 $resource  resource
     * @param string|BackedEnum|null                 $privilege privilege
     * @param string|Closure|AssertionInterface|null $assertion condition
     *
     * @return static
     *
     * @throws InvalidArgumentException
     */
    private function setRule(
        RuleType $type,
        string|BackedEnum|null $role,
        string|BackedEnum|null $resource,
        string|BackedEnum|null $privilege,
        string|Closure|AssertionInterface|null $assertion,
    ): static {
        $role = $role === null ? null : $this->requireRole($role);
        $resource = $resource === null ? null : $this->requireResource($resource);
        $privilege = $privilege === null ? null : $this->requirePrivilege($privilege);

        if (is_string($assertion) && !isset($this->assertions[$assertion]))
            throw new InvalidArgumentException("Unknown assertion: $assertion");

        $this->rules[$resource ?? self::ANY][$role ?? self::ANY][$privilege ?? self::ANY]
            = new Rule($type, $role, $resource, $privilege, $assertion);

        return $this;
    }

    /**
     * Check a rule's assertion
     *
     * @param Rule                 $rule      matched rule
     * @param string               $role      queried role
     * @param string|null          $resource  queried resource
     * @param string               $privilege queried privilege
     * @param array<string, mixed> $context   query data
     *
     * @return bool
     */
    private function applies(Rule $rule, string $role, ?string $resource, string $privilege, array $context): bool {
        $assertion = is_string($rule->assertion) ? $this->assertions[$rule->assertion] : $rule->assertion;

        return match (true) {
            $assertion === null => true,
            $assertion instanceof AssertionInterface => $assertion->assert($this, $role, $resource, $privilege, $context),
            default => $assertion($this, $role, $resource, $privilege, $context),
        };
    }

    /**
     * Group a role and its ancestors by inheritance distance
     *
     * @param string $role existing role name
     *
     * @return array<int, string[]>
     */
    private function roleLevels(string $role): array {
        $levels = [];
        $seen = [$role => true];
        $current = [$role];

        while (count($current) > 0) {
            $levels[] = $current;
            $next = [];
            foreach ($current as $name)
                foreach ($this->roles[$name]->parents as $parent) {
                    if (isset($seen[$parent])) continue;

                    $seen[$parent] = true;
                    $next[] = $parent;
                }
            $current = $next;
        }

        return $levels;
    }

    /**
     * Get a resource followed by its ancestors
     *
     * @param string $resource existing resource name
     *
     * @return string[]
     */
    private function resourceChain(string $resource): array {
        $chain = [];
        for ($name = $resource; $name !== null; $name = $this->resources[$name]->parent) $chain[] = $name;

        return $chain;
    }

    /**
     * Get the name of an existing role
     *
     * @param string|BackedEnum $role role
     *
     * @return string
     *
     * @throws InvalidArgumentException
     */
    private function requireRole(string|BackedEnum $role): string {
        $name = self::name($role);
        if (!isset($this->roles[$name])) throw new InvalidArgumentException("Unknown role: $name");

        return $name;
    }

    /**
     * Get the name of an existing resource
     *
     * @param string|BackedEnum $resource resource
     *
     * @return string
     *
     * @throws InvalidArgumentException
     */
    private function requireResource(string|BackedEnum $resource): string {
        $name = self::name($resource);
        if (!isset($this->resources[$name])) throw new InvalidArgumentException("Unknown resource: $name");

        return $name;
    }

    /**
     * Get the name of an existing privilege
     *
     * @param string|BackedEnum $privilege privilege
     *
     * @return string
     *
     * @throws InvalidArgumentException
     */
    private function requirePrivilege(string|BackedEnum $privilege): string {
        $name = self::name($privilege);
        if (!isset($this->privileges[$name])) throw new InvalidArgumentException("Unknown privilege: $name");

        return $name;
    }
}
