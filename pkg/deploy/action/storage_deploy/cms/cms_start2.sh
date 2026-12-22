#!/bin/bash
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

function log() {
	printf "[%s] %s\n" "`date -d today \"+%Y-%m-%d %H:%M:%S.%N\"`" "$1"
}

usage()
{
	echo "Usage:"
	echo "	    $0 -start"
	echo "	    startup CMS..."
	echo "	    $0 -stop"
	echo "	    kill CMS..."
	echo "	    $0 -check"
	echo "	    check CMS status..."
}

dbuser=`whoami`
loguser=`whoami`


check_process()
{
	cms_count=`ps -fu ${dbuser} | grep "cms server -start" | grep -vE '(grep|defunct)' | wc -l`
	return ${cms_count}
}

wait_for_success() {
	local attempts=$1
	local success_cmd=${@:2}

	i=0
	while ! ${success_cmd}; do
		echo -n "."
		sleep 1
		i=$((i + 1))
		if [ $i -eq ${attempts} ]; then
			log "cmd $2 timeout. current process[${cms_srv_pid}] EXIT."
			exit 1
		fi
	done
	
	echo ${success_cmd}
}

wait_for_cms_start() {
	wait_for_cms_srv_ready() {
		current_pid=$(ps -ef | grep "cms server -start" | grep -v grep | awk '{print $2}' | head -n 1)
		if [ -z "${current_pid}" ]; then
			return 1
		fi
		if [ "${current_pid}" -eq "${cms_srv_pid}" ]; then
			cms stat -server ${NODE_ID}| grep -q "TRUE"
		else
			log "another cms[${current_pid}] is running. current process[${cms_srv_pid}] EXIT."
			log `pgrep -f "cms server -start"`
			exit 1
		fi
	}
	wait_for_success 120 wait_for_cms_srv_ready
}

start_cms() {
	log "=========== start cms ${NODE_ID} ================"
	nohup cms server -start >> ${STATUS_LOG} 2>&1 &
	cms_srv_pid=$!
	log "=========== wait for cms server start, pid[${cms_srv_pid}]================"
	wait_for_cms_start
	cms_if_use_dss=`cms res -list | grep "dss" | wc -l`
	if [ $cms_if_use_dss -ne 0 ]; then
		log "=========== start dss ${NODE_ID} ================"
		cms res -start dss -node ${NODE_ID}
	fi
	# Register this node's home VIP only (and scanvip* on node0), then start.
	if [ -x "${CMS_INSTALL_PATH}/bin/vip${NODE_ID}_contrl.sh" ] || [ -x "${CMS_INSTALL_PATH}/bin/vip_contrl.sh" ]; then
		if ! cms res -list 2>/dev/null | awk '{print $1}' | grep -qi "^vip${NODE_ID}$"; then
			log "=========== add vip${NODE_ID} (home ${NODE_ID}) ================"
			cms res -add "vip${NODE_ID}" -type vip \
                -attr "script=${CMS_INSTALL_PATH}/bin/vip${NODE_ID}_contrl.sh,home_node=${NODE_ID},\
start_timeout=30000,stop_timeout=30000,check_timeout=10000,check_interval=5000,\
HB_TIMEOUT=5000,RESTART_TIMES=3" || true
		else
			cms res -edit "vip${NODE_ID}" \
                -attr "script=${CMS_INSTALL_PATH}/bin/vip${NODE_ID}_contrl.sh,home_node=${NODE_ID},\
start_timeout=30000,stop_timeout=30000,check_timeout=10000,check_interval=5000,\
HB_TIMEOUT=5000,RESTART_TIMES=3" || true
		fi
	fi
	if [ "${NODE_ID}" -eq 0 ] && [ -x "${CMS_INSTALL_PATH}/bin/scanvip_contrl.sh" ]; then
		for ((si = 0; si < 3; si++)); do
			if [ -x "${CMS_INSTALL_PATH}/bin/scanvip${si}_contrl.sh" ]; then
				if ! cms res -list 2>/dev/null | awk '{print $1}' | grep -qi "^scanvip${si}$"; then
					log "=========== add scanvip${si} ================"
					cms res -add "scanvip${si}" -type scanvip \
                        -attr "script=${CMS_INSTALL_PATH}/bin/scanvip${si}_contrl.sh,\
start_timeout=30000,stop_timeout=30000,check_timeout=10000,check_interval=5000,\
HB_TIMEOUT=5000,RESTART_TIMES=3" || true
				else
					cms res -edit "scanvip${si}" \
                        -attr "script=${CMS_INSTALL_PATH}/bin/scanvip${si}_contrl.sh,\
start_timeout=30000,stop_timeout=30000,check_timeout=10000,check_interval=5000,\
HB_TIMEOUT=5000,RESTART_TIMES=3" || true
				fi
			fi
		done
	fi
	cms_if_vip=`cms res -list | awk '{print $1}' | grep -ix "vip${NODE_ID}" | wc -l`
	if [ $cms_if_vip -ne 0 ]; then
		vip_count=$(grep -E '^VIP_MAP=' "${CMS_HOME}/cfg/vip.conf" 2>/dev/null | head -1 | tr ',' '\n' | wc -l)
		if [ "${vip_count}" -eq 0 ]; then
			vip_count=2
		fi
		for ((peer = 0; peer < vip_count; peer++)); do
			if [ "${peer}" -eq "${NODE_ID}" ]; then
				continue
			fi
			log "=========== stop vip${NODE_ID} on peer ${peer} ================"
			cms res -stop "vip${NODE_ID}" -node "${peer}" || true
		done
		log "=========== start vip${NODE_ID} on home ${NODE_ID} ================"
		cms res -start "vip${NODE_ID}" -node "${NODE_ID}"
	fi
	# SCAN VIP: only node0 triggers placement start
	if [ "${NODE_ID}" -eq 0 ] && [ -f "${CMS_HOME}/cfg/scan.conf" ]; then
		for sv in $(cms res -list | awk '{print $1}' | grep -i '^scanvip' || true); do
			log "=========== start $sv ==============="
			cms res -start "$sv" || true
		done
	fi
	if [ -x "${CMS_INSTALL_PATH}/bin/vip_failoverd.sh" ] && [ -f "${CMS_HOME}/cfg/vip.conf" ]; then
		log "=========== start vip_failoverd ================"
		CMS_HOME="${CMS_HOME}" "${CMS_INSTALL_PATH}/bin/vip_failoverd.sh" start || true
	fi
	log "=========== start ograc ${NODE_ID} ================"
	cms res -start db -node ${NODE_ID}
}

check_env() {
    if [ -z ${CMS_HOME} ]; then
        log "Environment Variable CMS_HOME NOT EXISTS!"
        exit 1
    fi
}

if [ $#	-ne 1 ]
then
	usage
	exit 1
fi

parm=$1


if [ "${parm}" = "-start" ]
then
	check_env
	CLUSTER_CONFIG="${CMS_HOME}/cfg/cluster.ini"
	CMS_INSTALL_PATH="${CMS_HOME}/service"
	set -e -u
	TMPCFG=$(mktemp /tmp/tmpcfg2.XXXXXXX) || exit 1
	log "create temp cfg file ${TMPCFG}"
	(cat ${CLUSTER_CONFIG} | sed 's/ *= */=/g') > $TMPCFG
	source $TMPCFG
	start_cms
	
elif [ "${parm}" = "-stop" ]
then
	if [ -n "${CMS_HOME:-}" ] && [ -x "${CMS_HOME}/service/bin/vip_failoverd.sh" ]; then
		CMS_HOME="${CMS_HOME}" "${CMS_HOME}/service/bin/vip_failoverd.sh" stop || true
	fi
	cms_count=`ps -u ${dbuser} | grep cms|grep -v grep |wc -l`
	if [ "$cms_count" -eq "0" ]
	then
		echo "cms_count = 0"
		echo "CMS_FAILED"
		exit 1
	elif [ "$cms_count" -eq "1" ] 
	then
		ps -u ${dbuser} | grep cms|grep -v grep | awk '{print "kill -9 " $1}' |sh
		echo "CMS_SUCCESS"
		exit 0
	else 
		cms_count=`ps -fu ${dbuser} | grep cms | grep ${OGDB_HOME} | grep -v grep | wc -l`
		if [ "$cms_count" -eq "0" ]
		then
			echo "cms_count  is 0"
			echo "CMS_FAILED"
			exit 1
		elif [ "$cms_count" -eq "1" ] 
		then
			ps -fu ${dbuser} | grep cms | grep ${OGDB_HOME} | grep -v grep | awk '{print "kill -9 " $2}' |sh
			echo "CMS_SUCCESS"
			exit 0
		else
			echo "cms_count   =  ${cms_count}"
			echo "CMS_FAILED"
			exit 1
		fi
	fi	
elif [ "${parm}" = "-check" ]
then
	check_process
	exit $?
		
else
	echo "CMS_FAILED"
	usage
	exit 1
fi

echo "CMS_SUCCESS"
exit 0
