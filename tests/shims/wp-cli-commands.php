<?php
/**
 * Just enough of WP-CLI's command registry to see which commands a plugin
 * leaves registered: WP_CLI::add_command(), add_hook(), do_hook() and
 * get_root_command(), modeled on WP-CLI 2.12 (php/class-wp-cli.php):
 *
 * - add_command() runs `before_add_command:<name>` with a CommandAddition
 *   and stops if it was aborted, adds the leaf under its parent, then runs
 *   `after_add_command:<name>`.
 * - add_hook() for a hook that already ran calls the callback at once.
 * - CompositeCommand::find_subcommand() walks a path; remove_subcommand()
 *   unsets one. Set $GLOBALS['__wp_cli_no_remove_subcommand'] before loading
 *   to model a WP-CLI without remove_subcommand().
 *
 * Aborts are recorded in $GLOBALS['__wp_cli_output'] as WP-CLI's warning.
 * Loaded only in separate-process tests, so no other test sees this WP_CLI.
 */

namespace WP_CLI\Dispatcher {

	final class CommandAddition {
		private $abort  = false;
		private $reason = '';

		public function abort( $reason = '' ) {
			$this->abort  = true;
			$this->reason = (string) $reason;
		}

		public function was_aborted() {
			return $this->abort;
		}

		public function get_reason() {
			return $this->reason;
		}
	}

	class CompositeCommandBase {
		/** @var string */
		public $name;

		/** @var string|object|null The class or callable the command runs. */
		public $callable;

		/** @var array<string, CompositeCommandBase> */
		protected $subcommands = [];

		public function __construct( $name, $callable = null ) {
			$this->name     = $name;
			$this->callable = $callable;

			// A command class contributes its public methods as subcommands,
			// the way CommandFactory builds them.
			if ( is_string( $callable ) && class_exists( $callable ) ) {
				foreach ( ( new \ReflectionClass( $callable ) )->getMethods( \ReflectionMethod::IS_PUBLIC ) as $method ) {
					if ( $method->getDeclaringClass()->getName() !== $callable || '_' === $method->name[0] || $method->isConstructor() ) {
						continue;
					}

					// An @subcommand tag names it; otherwise underscores become dashes.
					$name = preg_match( '/@subcommand\s+(\S+)/', (string) $method->getDocComment(), $tag ) ? $tag[1] : str_replace( '_', '-', $method->name );

					$this->subcommands[ $name ] = new static( $name );
				}
			}
		}

		public function add_subcommand( $name, $command ) {
			$this->subcommands[ $name ] = $command;
		}

		public function get_subcommands() {
			return $this->subcommands;
		}

		public function find_subcommand( &$args ) {
			$command = $this;

			while ( $args ) {
				$name = array_shift( $args );

				if ( ! isset( $command->subcommands[ $name ] ) ) {
					return false;
				}

				$command = $command->subcommands[ $name ];
			}

			return $command;
		}
	}

	if ( empty( $GLOBALS['__wp_cli_no_remove_subcommand'] ) ) {
		class CompositeCommand extends CompositeCommandBase {
			public function remove_subcommand( $name ) {
				if ( isset( $this->subcommands[ $name ] ) ) {
					unset( $this->subcommands[ $name ] );
				}
			}
		}
	} else {
		class CompositeCommand extends CompositeCommandBase {}
	}
}

namespace {

	if ( ! defined( 'WP_CLI' ) ) {
		define( 'WP_CLI', true );
	}

	if ( ! class_exists( 'WP_CLI_Command' ) ) {
		abstract class WP_CLI_Command {
			public function __construct() {}
		}
	}

	if ( ! class_exists( 'WP_CLI' ) ) {
		class WP_CLI {
			private static $hooks        = [];
			private static $hooks_passed = [];
			private static $root;

			public static function get_root_command() {
				if ( ! self::$root ) {
					self::$root = new \WP_CLI\Dispatcher\CompositeCommand( 'wp' );
				}

				return self::$root;
			}

			public static function add_hook( $when, $callback ) {
				if ( array_key_exists( $when, self::$hooks_passed ) ) {
					call_user_func_array( $callback, (array) self::$hooks_passed[ $when ] );
				}

				self::$hooks[ $when ][] = $callback;
			}

			public static function do_hook( $when, ...$args ) {
				self::$hooks_passed[ $when ] = $args;

				foreach ( self::$hooks[ $when ] ?? [] as $callback ) {
					call_user_func_array( $callback, $args );
				}
			}

			public static function add_command( $name, $callable, $args = [] ) {
				$addition = new \WP_CLI\Dispatcher\CommandAddition();
				self::do_hook( "before_add_command:{$name}", $addition );

				if ( $addition->was_aborted() ) {
					self::warning( "Aborting the addition of the command '{$name}' with reason: {$addition->get_reason()}." );
					return false;
				}

				$path   = preg_split( '/\s+/', $name );
				$leaf   = array_pop( $path );
				$parent = self::get_root_command()->find_subcommand( $path );

				if ( ! $parent ) {
					return false;
				}

				$parent->add_subcommand( $leaf, new \WP_CLI\Dispatcher\CompositeCommand( $leaf, $callable ) );

				self::do_hook( "after_add_command:{$name}" );
				return true;
			}

			public static function warning( $message ) {
				$GLOBALS['__wp_cli_output'][] = [ 'warning', $message ];
			}
		}
	}
}
