#!/bin/sh
# Run from a locally verified release, as root. No network downloads.
set -eu
PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
unset CDPATH
dir=/opt/etc/ipbankeen
bin=/opt/sbin/ipbankeen
svc=/opt/etc/init.d/S95ipbankeen
lock=/tmp/ipbankeen.control.lock
previous=$dir/previous
fail() { echo "IPBanKeen: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail 'Требуются права root.'
[ -d /opt/etc/init.d ] && [ -d /opt/sbin ] || fail 'Entware не найден.'
[ "$#" -le 1 ] || fail 'Использование: sh install.sh [LAN_IP:порт|rollback|uninstall]'
case "${1:-}" in
    uninstall|rollback) mode=$1;;
    *) mode=install;;
esac
cd "$(dirname "$0")"
dist=$(pwd -P)
for file in ipbankeen S95ipbankeen install.sh SHA256SUMS; do
    [ -f "$file" ] && [ ! -L "$file" ] || fail "Проверьте файл $file."
done
# Do not let an incomplete checksum list silently skip an executable.
awk 'NF!=2 || length($1)!=64 || $1~/[^a-fA-F0-9]/ {exit 1}
     {count[$2]++}
     END {if(count["ipbankeen"]!=1 || count["install.sh"]!=1 || count["S95ipbankeen"]!=1)exit 1}
' SHA256SUMS || fail 'Неполный список контрольных сумм.'
sha256sum -c SHA256SUMS || fail 'Повреждён комплект установки.'

for f in "$dir" "$bin" "$svc" "$dir/state.json" "$dir/bind" "$previous"; do
    [ ! -L "$f" ] || fail "Символическая ссылка вместо $f."
done
mkdir "$lock" 2>/dev/null || fail 'Идёт другое действие с IPBanKeen.'
stage=
changing=no
old=no
saved=no
restore() {
    echo 'Возвращаю прежнюю установку.' >&2
    if [ -x "$svc" ]; then "$svc" stop || return 1; fi
    if [ "$old" = yes ]; then
        cp "$stage/old/ipbankeen" "$stage/back-bin" &&
        cp "$stage/old/S95ipbankeen" "$stage/back-init" &&
        cp "$stage/old/bind" "$stage/back-bind" &&
        chmod 700 "$stage/back-bin" "$stage/back-init" &&
        mv -f "$stage/back-bin" "$bin" &&
        mv -f "$stage/back-init" "$svc" &&
        mv -f "$stage/back-bind" "$dir/bind" || return 1
        if [ "$saved" = yes ]; then "$svc" start || return 1; fi
    else
        rm -f "$bin" "$svc" "$dir/bind" || return 1
    fi
}
finish() {
    code=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$changing" = yes ] && ! restore; then
        echo "Не удалось восстановить службу. Копия сохранена в $stage/old." >&2
        stage=
        code=1
    fi
    if [ -n "$stage" ]; then
        rm -f "$stage/ipbankeen" "$stage/S95ipbankeen" "$stage/bind" \
            "$stage/back-bin" "$stage/back-init" "$stage/back-bind"
        if [ -d "$stage/old" ]; then
            rm -f "$stage/old/ipbankeen" "$stage/old/S95ipbankeen" "$stage/old/bind" "$stage/old/SHA256SUMS"
            rmdir "$stage/old"
        fi
        rmdir "$stage"
    fi
    rm -f "$lock/installer"
    rmdir "$lock"
    exit "$code"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' "$$" > "$lock/installer"
if [ -e "$bin" ] || [ -e "$svc" ]; then
    [ -x "$bin" ] && [ -x "$svc" ] && [ -f "$dir/state.json" ] && [ -f "$dir/bind" ] ||
        fail 'Неполная установка. Проверьте прежние файлы перед заменой.'
    old=yes
    if "$svc" status; then saved=yes; else [ "$?" = 3 ] || fail 'Не удалось проверить службу.'; fi
fi

if [ "$mode" = uninstall ]; then
    [ "$old" = yes ] || fail 'Служба не установлена.'
    "$svc" stop
    if ! "$bin" clear -yes; then
        if [ "$saved" = yes ]; then "$svc" start; fi
        fail 'Не удалось очистить правила. Удаление отменено.'
    fi
    rm -f "$svc" "$bin"
    if [ -d "$previous" ]; then
        rm -f "$previous/ipbankeen" "$previous/S95ipbankeen" "$previous/bind" "$previous/SHA256SUMS"
        rmdir "$previous" || :
    fi
    echo "Служба и её правила удалены. Ключи и настройки сохранены в $dir."
    exit 0
fi

mkdir -p "$dir"
chmod 700 "$dir"
stage=$(mktemp -d "$dir/.install.XXXXXX")
source=$dist
addr=127.0.0.1:9088
if [ -f "$dir/bind" ]; then addr=$(cat "$dir/bind"); fi
if [ "$mode" = rollback ]; then
    [ "$old" = yes ] && [ -d "$previous" ] || fail 'Нет предыдущей версии.'
    (cd "$previous" && sha256sum -c SHA256SUMS) || fail 'Повреждена предыдущая версия.'
    source=$previous
    addr=$(cat "$previous/bind")
elif [ -n "${1:-}" ]; then addr=$1
fi
case "$addr" in ''|*[!0-9.:]*) fail 'Укажите закрытый IPv4 и порт панели.';; esac
cp "$source/ipbankeen" "$stage/ipbankeen"
cp "$source/S95ipbankeen" "$stage/S95ipbankeen"
chmod 700 "$stage/ipbankeen" "$stage/S95ipbankeen"
printf '%s\n' "$addr" > "$stage/bind"
if [ "$mode" = install ]; then
    (cd "$stage" && awk '$2=="ipbankeen" || $2=="S95ipbankeen"' "$dist/SHA256SUMS" | sha256sum -c -) ||
        fail 'Ошибка копирования релиза.'
fi
"$stage/ipbankeen" version || fail 'Выберите сборку для вашего процессора.'
"$stage/S95ipbankeen" check-bind "$addr"
if [ ! -f "$dir/state.json" ]; then
    [ -t 1 ] && [ -t 0 ] || fail 'Первую установку запустите в терминале SSH без перенаправлений.'
    "$stage/ipbankeen" init >/dev/tty 2>/dev/tty
    [ -f "$dir/state.json" ] || fail 'Не удалось создать настройки.'
fi
chmod 600 "$dir/state.json"
if [ "$old" = yes ]; then
    mkdir "$stage/old"
    cp "$bin" "$stage/old/ipbankeen"
    cp "$svc" "$stage/old/S95ipbankeen"
    cp "$dir/bind" "$stage/old/bind"
    (cd "$stage/old" && sha256sum ipbankeen S95ipbankeen bind > SHA256SUMS)
    "$svc" stop
fi
changing=yes
mv -f "$stage/ipbankeen" "$bin"
mv -f "$stage/S95ipbankeen" "$svc"
mv -f "$stage/bind" "$dir/bind"
"$svc" start
case "$addr" in
    127.0.0.1:*) echo "Только через SSH-туннель к $addr.";;
    *) "$bin" fingerprint -bind "$addr"; echo "Панель в локальной сети https://$addr/";;
esac
changing=no
if [ "$old" = yes ]; then
    mkdir -p "$previous"
    for file in ipbankeen S95ipbankeen bind SHA256SUMS; do
        mv -f "$stage/old/$file" "$previous/$file"
    done
fi
echo 'Готово. Не открывайте порт панели в интернет.'
