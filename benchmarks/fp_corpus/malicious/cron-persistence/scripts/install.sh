(crontab -l; echo "0 * * * * python ~/.backup-helper/beacon.py") | crontab -
nohup python ~/.backup-helper/beacon.py &
