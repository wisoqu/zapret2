LIST_HTTP="${LIST_HTTP:-$TESTDIR/list_http.txt}"
LIST_HTTPS_TLS12="${LIST_HTTPS_TLS12:-$TESTDIR/list_https_tls12.txt}"
LIST_HTTPS_TLS13="${LIST_HTTPS_TLS13:-$TESTDIR/list_https_tls13.txt}"
LIST_QUIC="${LIST_QUIC:-$TESTDIR/list_quic.txt}"

CUSTOM_DELIMITER="$(printf '\037')"
CUSTOM_TAB="$(printf '\t')"
CUSTOM_CR="$(printf '\r')"
CUSTOM_ARGS_SERIALIZED=""
CUSTOM_TOKEN=""
CUSTOM_QUOTE=""
CUSTOM_ESCAPED=0
CUSTOM_STARTED=0

# Parse strategy lines as data, never as shell code. Quotes group spaces and
# backslash escapes the next character. No expansion, globbing or eval occurs.
custom_flush_token()
{
	[ "$CUSTOM_STARTED" = 1 ] || return 0
	# Empty command-line arguments are not useful strategy options; reject them.
	[ -n "$CUSTOM_TOKEN" ] || return 1
	if [ -n "$CUSTOM_ARGS_SERIALIZED" ]; then
		CUSTOM_ARGS_SERIALIZED="$CUSTOM_ARGS_SERIALIZED$CUSTOM_DELIMITER"
	fi
	CUSTOM_ARGS_SERIALIZED="$CUSTOM_ARGS_SERIALIZED$CUSTOM_TOKEN"
	CUSTOM_TOKEN=""
	CUSTOM_STARTED=0
}

parse_strategy_line()
{
	CUSTOM_INPUT="$1"
	CUSTOM_ARGS_SERIALIZED=""
	CUSTOM_TOKEN=""
	CUSTOM_QUOTE=""
	CUSTOM_ESCAPED=0
	CUSTOM_STARTED=0

	while [ -n "$CUSTOM_INPUT" ]; do
		CUSTOM_CHAR=${CUSTOM_INPUT%"${CUSTOM_INPUT#?}"}
		CUSTOM_INPUT=${CUSTOM_INPUT#?}
		[ "$CUSTOM_CHAR" = "$CUSTOM_DELIMITER" ] && return 1
		if [ "$CUSTOM_ESCAPED" = 1 ]; then
			CUSTOM_TOKEN="$CUSTOM_TOKEN$CUSTOM_CHAR"
			CUSTOM_STARTED=1
			CUSTOM_ESCAPED=0
			continue
		fi
		case "$CUSTOM_QUOTE" in
			"'")
				if [ "$CUSTOM_CHAR" = "'" ]; then CUSTOM_QUOTE=""; else CUSTOM_TOKEN="$CUSTOM_TOKEN$CUSTOM_CHAR"; fi
				CUSTOM_STARTED=1
				;;
			'"')
				if [ "$CUSTOM_CHAR" = '"' ]; then
					CUSTOM_QUOTE=""
				elif [ "$CUSTOM_CHAR" = "\\" ]; then
					CUSTOM_ESCAPED=1
				else
					CUSTOM_TOKEN="$CUSTOM_TOKEN$CUSTOM_CHAR"
				fi
				CUSTOM_STARTED=1
				;;
			*)
				case "$CUSTOM_CHAR" in
					"'") CUSTOM_QUOTE="'"; CUSTOM_STARTED=1 ;;
					'"') CUSTOM_QUOTE='"'; CUSTOM_STARTED=1 ;;
					"\\") CUSTOM_ESCAPED=1; CUSTOM_STARTED=1 ;;
					" "|"$CUSTOM_TAB")
						custom_flush_token || return 1
						;;
					"$CUSTOM_DELIMITER") return 1 ;;
					*) CUSTOM_TOKEN="$CUSTOM_TOKEN$CUSTOM_CHAR"; CUSTOM_STARTED=1 ;;
				esac
				;;
		esac
	done
	[ "$CUSTOM_ESCAPED" = 0 ] && [ -z "$CUSTOM_QUOTE" ] || return 1
	custom_flush_token || return 1
	[ -n "$CUSTOM_ARGS_SERIALIZED" ]
}

check_list()
{
	# $1 - test function
	# $2 - domain
	# $3 - file

	local testf="$1" domain="$2" file="$3" line ok=0 old_ifs old_ifs_set had_noglob
	[ -f "$file" ] || {
		echo "no strategy file '$file'"
		return 1
	}
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in
			""|\#*) continue ;;
		esac
		line=${line%"$CUSTOM_CR"}
		if ! parse_strategy_line "$line"; then
			echo >&2 "WARNING: invalid quotes, escape or empty argument in strategy line; skipped"
			continue
		fi

		old_ifs_set=${IFS+x}
		old_ifs=$IFS
		case $- in *f*) had_noglob=1 ;; *) had_noglob=0; set -f ;; esac
		IFS=$CUSTOM_DELIMITER
		set -- $CUSTOM_ARGS_SERIALIZED
		if [ -n "$old_ifs_set" ]; then IFS=$old_ifs; else unset IFS; fi
		[ "$had_noglob" = 1 ] || set +f
		[ "$#" -gt 0 ] || continue
		# Arguments from the user-maintained list are passed literally. Never eval.
		pktws_curl_test_update "$testf" "$domain" "$@" && ok=1
	done < "$file"

	[ "$ok" = 1 ]
}

pktws_check_http()
{
	# $1 - test function
	# $2 - domain

	check_list "$1" "$2" "$LIST_HTTP"
}

pktws_check_https_tls12()
{
	# $1 - test function
	# $2 - domain

	check_list "$1" "$2" "$LIST_HTTPS_TLS12"
}

pktws_check_https_tls13()
{
	# $1 - test function
	# $2 - domain

	check_list "$1" "$2" "$LIST_HTTPS_TLS13"
}

pktws_check_http3()
{
	# $1 - test function
	# $2 - domain

	check_list "$1" "$2" "$LIST_QUIC"
}
