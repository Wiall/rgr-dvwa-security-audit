<?php

if( isset( $_POST[ 'Submit' ]  ) ) {
	$target = $_REQUEST[ 'ip' ];

	// FIX CWE-78: суворо валідуємо IPv4 — метасимволи оболонки відсікаються.
	if( filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) === false ) {
		$html .= '<pre>ERROR: You have entered an invalid IP address.</pre>';
	} else {
		$arg = escapeshellarg( $target );

		if( stristr( php_uname( 's' ), 'Windows NT' ) ) {
			$cmd = shell_exec( 'ping ' . $arg );
		}
		else {
			$cmd = shell_exec( 'ping -c 4 ' . $arg );
		}

		// FIX CWE-79: кодування виводу.
		$html .= "<pre>" . htmlspecialchars( $cmd, ENT_QUOTES, 'UTF-8' ) . "</pre>";
	}
}

?>
