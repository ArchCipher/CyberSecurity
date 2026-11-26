COMPOSE = docker compose -f compose.yml

# start containers
all: up

# start containers and exec sh
up:
	$(COMPOSE) up --build -d
# 	until docker exec ftp-server true 2>/dev/null; do sleep; done
# 	docker exec -u 0 ftp-server sh -c \
# 		'apt-get update && apt-get install -y --no-install-recommends tcpdump'
# 	docker exec -it inquisitor sh

# stop containers
down:
	$(COMPOSE) down

# Print dockers' mac address and arp tables from host
arp:
	@for c in ftp-server ftp-client inquisitor; do \
    	echo "=== $$c ==="; \
    	docker exec "$$c" sh -c 'cat /sys/class/net/eth0/address && cat /proc/net/arp'; \
	done

# list images, containers, networks, volumes
test:
	$(COMPOSE) ps
	$(COMPOSE) images
	docker network ls --filter name=inq
	docker volume ls --filter name=ftpd

clean_images:
	docker rmi -f inquisitor:42 stilliard/pure-ftpd alpine:3.24.4 2>/dev/null || true

# stop containers
clean: down

# stop containers and remove docker volumes, containers, images
fclean: clean
	docker volume rm ftpd 2>/dev/null || true
	docker rm -f inquisitor ftp-client ftp-server 2>/dev/null || true

re: fclean all

.PHONY: all clean fclean re up down test arp