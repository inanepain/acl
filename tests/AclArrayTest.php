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

namespace Inane\Acl\Tests;

use Inane\Acl\Acl;
use Inane\Stdlib\Exception\InvalidArgumentException;
use Inane\Stdlib\Exception\RuntimeException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function json_decode;
use function json_encode;

use const JSON_THROW_ON_ERROR;

/**
 * Tests for array import and export of an `Acl`.
 *
 * @version fatal: No names found, cannot describe anything.
 */
final class AclArrayTest extends TestCase {
    private const array CONFIG = [
        'privileges' => ['read', 'edit'],
        'roles' => ['guest' => [], 'editor' => ['guest']],
        'resources' => ['blog' => null, 'blog.post' => 'blog'],
        'rules' => [
            ['type' => 'allow', 'role' => 'guest', 'resource' => null, 'privilege' => 'read'],
            ['type' => 'allow', 'role' => 'editor', 'resource' => 'blog', 'privilege' => 'edit', 'assertion' => 'isOwner'],
        ],
    ];

    public function testRoundTripThroughJson(): void {
        $config = json_decode(json_encode(self::CONFIG, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
        $acl = Acl::fromArray($config, self::assertions());

        self::assertSame(self::CONFIG, $acl->toArray());
        self::assertTrue($acl->isAllowed('editor', 'blog.post', 'edit', ['owner' => true]));
        self::assertFalse($acl->isAllowed('editor', 'blog.post', 'edit'));
    }

    public function testParentsMayFollowChildren(): void {
        $acl = Acl::fromArray([
            'roles' => ['editor' => ['guest'], 'guest' => []],
            'resources' => ['blog.post' => 'blog', 'blog' => null],
        ]);

        self::assertTrue($acl->inheritsRole('editor', 'guest'));
        self::assertSame('blog', $acl->getResource('blog.post')->parent);
    }

    public function testNumericNames(): void {
        $acl = Acl::fromArray(['roles' => ['1' => [], '2' => ['1']]]);

        self::assertTrue($acl->inheritsRole('2', '1'));
    }

    public function testUnnamedAssertionCannotBeExported(): void {
        $acl = new Acl()->allow(null, null, null, static fn() => false);

        $this->expectException(RuntimeException::class);

        $acl->toArray();
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('invalidConfigs')]
    public function testInvalidConfigThrows(array $config): void {
        $this->expectException(InvalidArgumentException::class);

        Acl::fromArray($config, self::assertions());
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function invalidConfigs(): array {
        $rule = ['type' => 'allow', 'role' => null, 'resource' => null, 'privilege' => null];

        return [
            'unknown key' => [['rule' => []]],
            'section not an array' => [['roles' => 'guest']],
            'parents not an array' => [['roles' => ['editor' => 'guest']]],
            'role cycle' => [['roles' => ['a' => ['b'], 'b' => ['a']]]],
            'resource cycle' => [['resources' => ['a' => 'a']]],
            'missing parent' => [['roles' => ['a' => ['b']]]],
            'rule not an array' => [['rules' => ['allow']]],
            'misspelt rule key' => [['rules' => [$rule + ['privlege' => 'read']]]],
            'missing rule key' => [['rules' => [['type' => 'allow', 'role' => null, 'resource' => null]]]],
            'bad rule type' => [['rules' => [['type' => 'permit'] + $rule]]],
            'unknown assertion' => [['rules' => [$rule + ['assertion' => 'nope']]]],
        ];
    }

    /**
     * @return array<string, \Closure>
     */
    private static function assertions(): array {
        return [
            'isOwner' => static fn(Acl $acl, string $role, ?string $resource, string $privilege, array $context): bool => $context['owner'] ?? false,
        ];
    }
}
