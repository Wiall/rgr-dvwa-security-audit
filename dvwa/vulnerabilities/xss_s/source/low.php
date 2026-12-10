<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// FIX CWE-79: кодування перед збереженням.
	$message = stripslashes( $message );
	$message = htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' );
	$name = stripslashes( $name );
	$name = htmlspecialchars( $name, ENT_QUOTES, 'UTF-8' );

	// FIX CWE-89: параметризований INSERT.
	$stmt = mysqli_prepare(
		$GLOBALS["___mysqli_ston"],
		"INSERT INTO guestbook ( comment, name ) VALUES ( ?, ? )"
	);
	mysqli_stmt_bind_param( $stmt, "ss", $message, $name );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_close( $stmt );
}

?>
