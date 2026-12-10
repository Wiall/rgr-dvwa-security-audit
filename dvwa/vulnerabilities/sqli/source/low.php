<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	$id = $_REQUEST[ 'id' ];

	switch ($_DVWA['SQLI_DB']) {
		case MYSQL:
			// FIX CWE-89: параметризований запит замість конкатенації.
			$stmt = mysqli_prepare(
				$GLOBALS["___mysqli_ston"],
				"SELECT first_name, last_name FROM users WHERE user_id = ?"
			);
			mysqli_stmt_bind_param( $stmt, "s", $id );
			mysqli_stmt_execute( $stmt );
			$result = mysqli_stmt_get_result( $stmt );

			while( $row = mysqli_fetch_assoc( $result ) ) {
				$first = $row["first_name"];
				$last  = $row["last_name"];

				// FIX CWE-79: кодування виводу.
				$e_id    = htmlspecialchars( $id,    ENT_QUOTES, 'UTF-8' );
				$e_first = htmlspecialchars( $first, ENT_QUOTES, 'UTF-8' );
				$e_last  = htmlspecialchars( $last,  ENT_QUOTES, 'UTF-8' );

				$html .= "<pre>ID: {$e_id}<br />First name: {$e_first}<br />Surname: {$e_last}</pre>";
			}

			mysqli_stmt_close( $stmt );
			mysqli_close($GLOBALS["___mysqli_ston"]);
			break;
		case SQLITE:
			global $sqlite_db_connection;

			// FIX CWE-89: підготовлений вираз для SQLite.
			$stmt = $sqlite_db_connection->prepare(
				'SELECT first_name, last_name FROM users WHERE user_id = :id;'
			);
			$stmt->bindValue( ':id', $id, SQLITE3_TEXT );
			try {
				$results = $stmt->execute();
			} catch (Exception $e) {
				echo 'Caught exception: ' . $e->getMessage();
				exit();
			}

			if ($results) {
				while ($row = $results->fetchArray()) {
					$first = $row["first_name"];
					$last  = $row["last_name"];

					$e_id    = htmlspecialchars( $id,    ENT_QUOTES, 'UTF-8' );
					$e_first = htmlspecialchars( $first, ENT_QUOTES, 'UTF-8' );
					$e_last  = htmlspecialchars( $last,  ENT_QUOTES, 'UTF-8' );

					$html .= "<pre>ID: {$e_id}<br />First name: {$e_first}<br />Surname: {$e_last}</pre>";
				}
			} else {
				echo "Error in fetch ".$sqlite_db->lastErrorMsg();
			}
			break;
	}
}

?>
