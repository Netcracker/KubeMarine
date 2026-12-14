#!/bin/bash

if [[ $EUID -ne 0 ]]; then
   echo "Root access required"
   exit 1
fi

# "etcdctl etcd-defrag ..." runs etcd-defrag tool from ETCD_DEFRAG_IMAGE instead of etcdctl
ETCD_DEFRAG=""
if [ "$1" == "etcd-defrag" ]; then
  shift
  if [ -z "${ETCD_DEFRAG_IMAGE}" ]; then
    echo "ETCD_DEFRAG_IMAGE is not set. Run the command as: ETCD_DEFRAG_IMAGE=<registry>/ahrtr/etcd-defrag:<version> etcdctl etcd-defrag ..."
    exit 1
  fi
  ETCD_DEFRAG="true"
fi

if ! ctr --version &> /dev/null; then
  echo "ctr is not available to run container, exiting with error..."
  exit 1
fi

# Try to read pod yaml from kubernetes
ETCD_POD_NAME=$(kubectl get pods -n kube-system | tac | grep Running | grep '1/1' | grep etcd | awk '{print $1; exit}')
if [ -n "${ETCD_POD_NAME}" ] && [ "$?" -eq '0' ]; then
  ETCD_POD_CONFIG=$(kubectl get pod "${ETCD_POD_NAME}" -n kube-system -o yaml)
fi

# If failed to get configuration from kubernetes
if [ -z "${ETCD_POD_CONFIG}" ] || [ "$?" -ne '0' ]; then
  # Try to read pod yaml config from local dir
  if [ -f "/etc/kubernetes/manifests/etcd.yaml" ]; then
    ETCD_POD_CONFIG=$(cat /etc/kubernetes/manifests/etcd.yaml)
  else
    echo "Unable to find etcd configuration neither in kubernetes nor on host, exiting with error..."
    exit 1
  fi
fi

# If any pod configuration detected
if [ -n "${ETCD_POD_CONFIG}" ]; then
  ETCD_CERT=$(echo "${ETCD_POD_CONFIG}" | grep '\- --cert-file' | sed s/=/\\n/g | sed -n 2p)
  ETCD_KEY=$(echo "${ETCD_POD_CONFIG}" | grep '\- --key-file' | sed s/=/\\n/g | sed -n 2p)
  ETCD_CA=$(echo "${ETCD_POD_CONFIG}" | grep '\- --trusted-ca-file' | sed s/=/\\n/g | sed -n 2p)
  ETCD_ENDPOINTS=$(echo "${ETCD_POD_CONFIG}" | grep '\- --initial-cluster=' | sed -e 's/\s*- --initial-cluster=//g' -e "s/[a-zA-Z0-9\.-]*=//g" -e "s/2380/2379/g")
  if [ -z "${ETCD_IMAGE}" ];then
    ETCD_IMAGE=$(echo "${ETCD_POD_CONFIG}" | grep ' image:' | awk '{print $2; exit}')
  fi
  if [ -z "${ETCD_MOUNTS}" ];then
    ETCD_MOUNTS=""
    ETCD_MOUNTS_RAW=$(echo "${ETCD_POD_CONFIG}" | grep ' mountPath: ')
    while IFS= read -r line; do
        volume=$(echo "${line}" | awk '{print $3; exit}')
        ETCD_MOUNTS="${ETCD_MOUNTS} -mount type=bind,src=${volume},dst=${volume},options=rbind:rw"
    done <<< "${ETCD_MOUNTS_RAW}"
  fi

  # User can override some of our "default" etcdctl args (see cases).
  # If user passed his own arg, then our "default" arg will be NULLed.
  USER_ARGS=("$@")
  opts=$(getopt --quiet --longoptions "cert:,key:,cacert:,endpoints:" -o '' -- "$@")
  eval set --$opts
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --cert)
        ETCD_CERT=""
        shift 2
        ;;
      --key)
        ETCD_KEY=""
        shift 2
        ;;
      --cacert)
        ETCD_CA=""
        shift 2
        ;;
      --endpoints)
        ETCD_ENDPOINTS=""
        shift 2
        ;;
      --)
        # skip remained options
        break
        ;;
      *)
        # skip unknown options
        shift 1
        ;;
    esac
  done
  # If our default arg is not NULLed, then user did not provided his own flag and we should append our default.
  # Otherwise arg is already provided by user and thus our default arg should not be appended.
  if [ -n "$ETCD_CERT" ]; then
    USER_ARGS+=("--cert=$ETCD_CERT")
  fi
  if [ -n "$ETCD_KEY" ]; then
    USER_ARGS+=("--key=$ETCD_KEY")
  fi
  if [ -n "$ETCD_CA" ]; then
    USER_ARGS+=("--cacert=$ETCD_CA")
  fi
  if [ -n "$ETCD_ENDPOINTS" ]; then
    USER_ARGS+=("--endpoints=$ETCD_ENDPOINTS")
  fi

  RUN_IMAGE="${ETCD_IMAGE}"
  if [ -n "${ETCD_DEFRAG}" ]; then
    RUN_IMAGE="${ETCD_DEFRAG_IMAGE}"
  fi

  ETCD_REGISTRY=$(echo ${RUN_IMAGE} | cut -d "/" -f1)
  ctr_default_pull_opts=$(cat /etc/ctr/kubemarine_ctr_flags.conf |  grep "^*=" | sed "s/^*=//;")
  ctr_pull_opts=$(cat /etc/ctr/kubemarine_ctr_flags.conf |  grep "^${ETCD_REGISTRY}=" | sed "s/^${ETCD_REGISTRY}=//;")
  container_id="$(cat /proc/sys/kernel/random/uuid | sed 's/[-]//g' | head -c 20; echo;)"
  ctr image pull ${ctr_default_pull_opts} ${ctr_pull_opts} ${RUN_IMAGE} > /dev/null 2>&1

  if [ -n "${ETCD_DEFRAG}" ]; then
    # ctr run replaces the whole process args, so the binary must be passed explicitly
    ctr run --net-host --rm --user 0 ${ETCD_MOUNTS} ${RUN_IMAGE} "etcd-defrag-${container_id}" \
      etcd-defrag "${USER_ARGS[@]}"
    exit $?
  fi

  ctr run --net-host --rm ${ETCD_MOUNTS} --env ETCDCTL_API=3 ${ETCD_IMAGE} "etcdctl-${container_id}" \
	  etcdctl "${USER_ARGS[@]}"
  exit $?
fi
