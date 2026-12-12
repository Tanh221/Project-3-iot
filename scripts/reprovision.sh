#!/usr/bin/env bash
# Cấp lại chứng thư cho thiết bị: reset token trên CA (thu hồi chứng thư cũ), xóa volume, enroll lại.
# Dùng:  bash scripts/reprovision.sh          # cả device-a và device-b
#        bash scripts/reprovision.sh b        # chỉ device-b
set -euo pipefail
cd "$(dirname "$0")/.."

devs=("$@")
[ ${#devs[@]} -eq 0 ] && devs=(a b)

touch .env
for d in "${devs[@]}"; do
  case "$d" in a|b) ;; *) echo "Thiết bị không hợp lệ: $d (chỉ a hoặc b)"; exit 1 ;; esac
  out=$(docker compose exec -T ca python provision.py "device-$d")
  echo "$out" | grep -E '^\(đã thu hồi' || true
  tok=$(echo "$out" | awk '/^token/{print $3}')
  [ -n "$tok" ] || { echo "Không lấy được token cho device-$d"; exit 1; }
  # Chỉ thay biến token của thiết bị này; GIỮ NGUYÊN các biến khác trong .env (vd CA_ADMIN_TOKEN)
  sed -i "/^DEVICE_${d^^}_TOKEN=/d" .env
  echo "DEVICE_${d^^}_TOKEN=$tok" >> .env
  # Xóa cert cũ của thiết bị để nó enroll lại từ đầu
  docker compose rm -sf "device-$d"
  docker volume rm -f "project3_device-$d-data"
done
svc=(); for d in "${devs[@]}"; do svc+=("device-$d"); done
docker compose up -d --build "${svc[@]}"
echo "Done: .env cập nhật (giữ nguyên biến khác), thiết bị ${devs[*]} đã enroll lại"