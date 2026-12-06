#!/bin/bash

nohup python3 callback.py --listen 172.17.0.1:443 --public-url "https://host.docker.internal" --cert cert.pem --key key.pem > call.log &
