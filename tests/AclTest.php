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
use Inane\Acl\AssertionInterface;
use Inane\Stdlib\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

enum Privilege: string {
    case Read = 'read';
    case Edit = 'edit';
}

enum Level: int {
    case Admin = 1;
}

/**
 * Tests for managing and querying an `Acl`.
 *
 * @version fatal: No names found, cannot describe anything.
 */
final class AclTest extends TestCase {
    private Acl $acl;

    protected function setUp(): void {
        $this->acl = new Acl()
            ->addPrivilege('read', 'edit', 'delete')
            ->addRole('guest')
            ->addRole('member', ['guest'])
            ->addRole('editor', ['member'])
            ->addResource('blog')
            ->addResource('post', 'blog')
            ->addResource('comment', 'post');
    }

    public function testDeniedByDefault(): void {
        self::assertFalse($this->acl->isAllowed('guest', 'blog', 'read'));
        self::assertFalse($this->acl->isAllowed('guest', null, 'read'));
    }

    public function testRolesAndResourcesInherit(): void {
        $this->acl->allow('guest', 'blog', 'read');

        self::assertTrue($this->acl->isAllowed('editor', 'comment', 'read'));
        self::assertFalse($this->acl->isAllowed('editor', null, 'read'));
        self::assertTrue($this->acl->inheritsRole('editor', 'guest'));
        self::assertFalse($this->acl->inheritsRole('guest', 'editor'));
        self::assertFalse($this->acl->inheritsRole('guest', 'guest'));
    }

    public function testNearerRoleWins(): void {
        $this->acl->allow('guest', 'blog', 'read')->deny('member', 'blog', 'read');

        self::assertTrue($this->acl->isAllowed('guest', 'blog', 'read'));
        self::assertFalse($this->acl->isAllowed('editor', 'blog', 'read'));
    }

    public function testNearerResourceOutranksNearerRole(): void {
        $this->acl->allow('guest', 'post', 'read')->deny('editor', 'blog', 'read');

        self::assertTrue($this->acl->isAllowed('editor', 'post', 'read'));
        self::assertFalse($this->acl->isAllowed('editor', 'blog', 'read'));
    }

    public function testNamedPrivilegeBeforeAny(): void {
        $this->acl->allow('member', 'blog', null)->deny('member', 'blog', 'delete');

        self::assertSame(['read', 'edit'], $this->acl->getAllowedPrivileges('member', 'blog'));
    }

    public function testAnyRoleAndResourceAreLast(): void {
        $this->acl->allow(null, null, 'read')->deny('guest', null, 'read');

        self::assertFalse($this->acl->isAllowed('editor', 'post', 'read'));

        $this->acl->removeRule('guest', null, 'read');

        self::assertTrue($this->acl->isAllowed('editor', 'post', 'read'));
    }

    /**
     * @param string[] $parents
     */
    #[DataProvider('parentOrders')]
    public function testDenyWinsBetweenEqualParents(array $parents): void {
        $this->acl->addRole('banned')->addRole('both', $parents)
            ->allow('guest', 'blog', 'read')
            ->deny('banned', 'blog', 'read');

        self::assertFalse($this->acl->isAllowed('both', 'blog', 'read'));
    }

    /**
     * @return array<string, array{string[]}>
     */
    public static function parentOrders(): array {
        return [
            'allow first' => [['guest', 'banned']],
            'deny first' => [['banned', 'guest']],
        ];
    }

    public function testRuleIsReplaced(): void {
        $this->acl->deny('guest', 'blog', 'read')->allow('guest', 'blog', 'read');

        self::assertCount(1, $this->acl->getRules());
        self::assertTrue($this->acl->isAllowed('guest', 'blog', 'read'));
    }

    public function testConditionalRule(): void {
        $this->acl->allow('member', 'post', 'edit', static fn(Acl $acl, string $role, ?string $resource, string $privilege, array $context) => $context['owner'] ?? false);

        self::assertTrue($this->acl->isAllowed('editor', 'post', 'edit', ['owner' => true]));
        self::assertFalse($this->acl->isAllowed('editor', 'post', 'edit'));
        self::assertSame(['edit'], $this->acl->getAllowedPrivileges('member', 'post', ['owner' => true]));
    }

    public function testFailedAssertionFallsThrough(): void {
        $never = new class implements AssertionInterface {
            public function assert(Acl $acl, string $role, ?string $resource, string $privilege, array $context): bool {
                return false;
            }
        };
        $this->acl->allow('guest', 'blog', 'read')->deny('member', 'blog', 'read', $never);

        self::assertTrue($this->acl->isAllowed('member', 'blog', 'read'));
    }

    public function testEnumNames(): void {
        $acl = new Acl()->addRole(Level::Admin)->addPrivilege(Privilege::Read)->allow(Level::Admin, null, Privilege::Read);

        self::assertTrue($acl->isAllowed('1', null, 'read'));
        self::assertTrue($acl->hasPrivilege(Privilege::Read));
        self::assertSame(['read'], $acl->getPrivileges());
        self::assertSame('1', $acl->getRole(Level::Admin)->name);
    }

    public function testRemoveRole(): void {
        $this->acl->allow('member', 'blog', 'read')->removeRole('member');

        self::assertFalse($this->acl->hasRole('member'));
        self::assertSame([], $this->acl->getRole('editor')->parents);
        self::assertSame([], $this->acl->getRules());
    }

    public function testRemoveResourceRemovesDescendants(): void {
        $this->acl->allow('guest', 'comment', 'read')->removeResource('post');

        self::assertTrue($this->acl->hasResource('blog'));
        self::assertFalse($this->acl->hasResource('post'));
        self::assertFalse($this->acl->hasResource('comment'));
        self::assertCount(1, $this->acl->getResources());
        self::assertSame([], $this->acl->getRules());
    }

    public function testRemovePrivilege(): void {
        $this->acl->allow('guest', 'blog', 'read')->removePrivilege('read');

        self::assertSame(['edit', 'delete'], $this->acl->getPrivileges());
        self::assertSame([], $this->acl->getRules());
    }

    /**
     * @param callable(Acl): mixed $action
     */
    #[DataProvider('invalidActions')]
    public function testInvalidActionThrows(callable $action): void {
        $this->expectException(InvalidArgumentException::class);

        $action($this->acl);
    }

    /**
     * @return array<string, array{callable(Acl): mixed}>
     */
    public static function invalidActions(): array {
        return [
            'duplicate role' => [static fn(Acl $acl) => $acl->addRole('guest')],
            'duplicate resource' => [static fn(Acl $acl) => $acl->addResource('blog')],
            'duplicate privilege' => [static fn(Acl $acl) => $acl->addPrivilege('read')],
            'duplicate assertion' => [static fn(Acl $acl) => $acl->addAssertion('a', static fn() => true)->addAssertion('a', static fn() => true)],
            'empty name' => [static fn(Acl $acl) => $acl->addRole('')],
            'unknown parent role' => [static fn(Acl $acl) => $acl->addRole('x', ['nobody'])],
            'own parent' => [static fn(Acl $acl) => $acl->addRole('x', ['x'])],
            'unknown parent resource' => [static fn(Acl $acl) => $acl->addResource('x', 'nothing')],
            'unknown role in rule' => [static fn(Acl $acl) => $acl->deny('nobody', 'blog', 'read')],
            'unknown resource in rule' => [static fn(Acl $acl) => $acl->deny('guest', 'nothing', 'read')],
            'unknown privilege in rule' => [static fn(Acl $acl) => $acl->deny('guest', 'blog', 'raed')],
            'unknown assertion in rule' => [static fn(Acl $acl) => $acl->allow('guest', 'blog', 'read', 'nope')],
            'unknown role in query' => [static fn(Acl $acl) => $acl->isAllowed('nobody', 'blog', 'read')],
            'unknown resource in query' => [static fn(Acl $acl) => $acl->isAllowed('guest', 'nothing', 'read')],
            'unknown privilege in query' => [static fn(Acl $acl) => $acl->isAllowed('guest', 'blog', 'raed')],
            'remove unknown role' => [static fn(Acl $acl) => $acl->removeRole('nobody')],
            'remove unknown resource' => [static fn(Acl $acl) => $acl->removeResource('nothing')],
            'remove unknown privilege' => [static fn(Acl $acl) => $acl->removePrivilege('raed')],
        ];
    }
}
