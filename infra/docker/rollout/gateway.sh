#!/bin/sh
set -eu

render() {
    envsubst '${API_UPSTREAM} ${CONSOLE_UPSTREAM}' \
        < /opt/osha/rollout/nginx.conf.template > "$1"
}

case "${1:-}" in
    start)
        if [ ! -f /state/nginx.conf ]; then
            export API_UPSTREAM="$BLUE_API" CONSOLE_UPSTREAM="$BLUE_CONSOLE"
            render /state/nginx.conf
        fi
        nginx -t -c /state/nginx.conf
        exec nginx -c /state/nginx.conf -g 'daemon off;'
        ;;
    blue)
        export API_UPSTREAM="$BLUE_API" CONSOLE_UPSTREAM="$BLUE_CONSOLE"
        ;;
    green)
        export API_UPSTREAM="$GREEN_API" CONSOLE_UPSTREAM="$GREEN_CONSOLE"
        ;;
    *)
        echo "Usage: gateway.sh start|blue|green" >&2
        exit 2
        ;;
esac

if ! mkdir /state/switch.lock; then
    echo "Another traffic switch is in progress." >&2
    exit 1
fi
trap 'rmdir /state/switch.lock' EXIT
trap 'exit 1' HUP INT TERM

if ! wget -q -T 5 -O /dev/null "http://$API_UPSTREAM/health/ready"; then
    echo "Target API is not ready; traffic configuration unchanged." >&2
    exit 1
fi
if ! wget -q -T 5 -O /dev/null "http://$CONSOLE_UPSTREAM/"; then
    echo "Target console is not ready; traffic configuration unchanged." >&2
    exit 1
fi
render /state/nginx.next.conf
nginx -t -c /state/nginx.next.conf
cp /state/nginx.conf /state/nginx.previous.conf
mv /state/nginx.next.conf /state/nginx.conf
if ! nginx -s reload -c /state/nginx.conf; then
    mv /state/nginx.previous.conf /state/nginx.conf
    nginx -s reload -c /state/nginx.conf
    echo "Traffic switch failed; previous configuration restored." >&2
    exit 1
fi
echo "Gateway reloaded for $1; previous workers drain existing connections."
