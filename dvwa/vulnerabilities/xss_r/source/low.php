<?php

header ("X-XSS-Protection: 0");

if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// FIX CWE-79: кодування виводу — <script> стає інертним текстом.
	$name = htmlspecialchars( $_GET[ 'name' ], ENT_QUOTES, 'UTF-8' );

	$html .= '<pre>Hello ' . $name . '</pre>';
}

?>
