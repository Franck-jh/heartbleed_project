echo "Simulating login with username=$1 and password=$2"
curl -k -v --max-time 3 \
  --data-urlencode "username=$1" \
  --data-urlencode "password=$2" \
  https://localhost:4433/submit