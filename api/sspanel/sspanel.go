package sspanel

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/go-resty/resty/v2"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common"
	"github.com/Mtoly/XrayRP/common/versioninfo"
)

var (
	firstPortRe  = regexp.MustCompile(`(?m)port=(?P<outport>\d+)#?`) // First Port
	secondPortRe = regexp.MustCompile(`(?m)port=\d+#(\d+)`)          // Second Port
	hostRe       = regexp.MustCompile(`(?m)host=([\w.]+)\|?`)        // Host
)

// APIClient create a api client to the panel.
type APIClient struct {
	client              *resty.Client
	APIHost             string
	NodeID              int
	Key                 string
	NodeType            string
	EnableVless         bool
	VlessFlow           string
	SpeedLimit          float64
	DeviceLimit         int
	DisableCustomConfig bool
	LocalRuleList       []api.DetectRule
	LastReportOnline    map[int]int
	lastReportAt        time.Time
	access              sync.Mutex
	version             string
	eTags               sync.Map
	queueMu             sync.Mutex
	durable             bool
	lastBatch           int64
	list                listState
	failed              atomic.Int64
	lastLatency         atomic.Int64
	boundary            atomic.Int64
}

// New create api instance
func New(apiConfig *api.Config) *APIClient {
	client := resty.New()

	client.SetRetryCount(3)
	if apiConfig.Timeout > 0 {
		client.SetTimeout(time.Duration(apiConfig.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			// v.Response contains the last response from the server
			// v.Err contains the original error
			log.Printf("SSPanel transport error (%T)", v.Err)
		}
	})

	client.SetBaseURL(apiConfig.APIHost)
	client.SetHeader("X-XrayRP-Sync", "2")
	// Create Key for each requests
	client.SetQueryParam("key", apiConfig.Key)
	// Add support for muKey
	client.SetQueryParam("muKey", apiConfig.Key)
	// Read local rule list
	localRuleList := readLocalRuleList(apiConfig.RuleListPath)

	return &APIClient{
		client:              client,
		NodeID:              apiConfig.NodeID,
		Key:                 apiConfig.Key,
		APIHost:             apiConfig.APIHost,
		NodeType:            apiConfig.NodeType,
		EnableVless:         apiConfig.EnableVless,
		VlessFlow:           apiConfig.VlessFlow,
		SpeedLimit:          apiConfig.SpeedLimit,
		DeviceLimit:         apiConfig.DeviceLimit,
		LocalRuleList:       localRuleList,
		DisableCustomConfig: apiConfig.DisableCustomConfig,
		LastReportOnline:    make(map[int]int),
	}
}

// readLocalRuleList reads the local rule list file
func readLocalRuleList(path string) (LocalRuleList []api.DetectRule) {
	LocalRuleList = make([]api.DetectRule, 0)
	if path != "" {
		// open the file
		file, err := os.Open(path)

		// handle errors while opening
		if err != nil {
			log.Printf("Error when opening file: %s", err)
			return LocalRuleList
		}
		defer file.Close()

		fileScanner := bufio.NewScanner(file)

		// read line by line
		for fileScanner.Scan() {
			pattern, err := common.SafeCompileRegex(fileScanner.Text())
			if err != nil {
				log.Printf("Invalid rule regex: %s, skipping", err)
				continue
			}
			LocalRuleList = append(LocalRuleList, api.DetectRule{
				ID:      -1,
				Pattern: pattern,
			})
		}
		// handle first encountered error while reading
		if err := fileScanner.Err(); err != nil {
			log.Printf("Error while reading file: %s", err)
			return
		}
	}

	return LocalRuleList
}

// Describe return a description of the client
func (c *APIClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: c.APIHost, NodeID: c.NodeID, Key: "", NodeType: c.NodeType}
}

// Debug set the client debug for client
func (c *APIClient) Debug() {
	c.client.SetDebug(true)
}

func (c *APIClient) NextBoundary() int64 { return c.boundary.Load() }
func (c *APIClient) InvalidateUsers()    { c.eTags.Delete("users") }
func (c *APIClient) validator(key string) string {
	v, _ := c.eTags.Load(key)
	tag, _ := v.(string)
	return tag
}

func (c *APIClient) assembleURL(path string) string {
	return c.APIHost + path
}

func (c *APIClient) parseResponse(res *resty.Response, path string, err error) (*Response, error) {
	if err != nil {
		return nil, fmt.Errorf("request %s failed (%T)", path, err)
	}

	if res == nil {
		return nil, fmt.Errorf("missing response for %s", path)
	}
	if res.StatusCode() >= 400 {
		return nil, fmt.Errorf("request %s failed: status %d", c.assembleURL(path), res.StatusCode())
	}
	if res.StatusCode() != 200 {
		return nil, fmt.Errorf("invalid response for %s", path)
	}
	response, ok := res.Result().(*Response)
	if !ok || response == nil {
		return nil, fmt.Errorf("missing response for %s", path)
	}

	if response.Ret != 1 {
		return nil, fmt.Errorf("request %s returned unexpected ret code", c.assembleURL(path))
	}
	return response, nil
}

// GetNodeInfo will pull NodeInfo Config from ssPanel
func (c *APIClient) GetNodeInfo() (nodeInfo *api.NodeInfo, err error) {
	path := fmt.Sprintf("/mod_mu/nodes/%d/info", c.NodeID)
	res, err := c.client.R().
		SetResult(&Response{}).
		SetHeader("If-None-Match", c.validator("node")).
		ForceContentType("application/json").
		Get(path)
	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if err == nil && res != nil && res.StatusCode() == 304 {
		return nil, errors.New(api.NodeNotModified)
	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	nodeInfoResponse := new(NodeInfoResponse)

	if err := json.Unmarshal(response.Data, nodeInfoResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(nodeInfoResponse), err)
	}

	// determine ssPanel version, if disable custom config or version < 2021.11, then use old api
	c.version = nodeInfoResponse.Version
	var isExpired bool
	if compareVersion(c.version, "2021.11") == -1 {
		isExpired = true
	}

	naive := strings.EqualFold(c.NodeType, "NaiveProxy") || strings.EqualFold(c.NodeType, "Naive")
	masque := strings.EqualFold(c.NodeType, "MASQUE")
	if masque != (nodeInfoResponse.Sort == 20) {
		return nil, errors.New("SSPanel MASQUE requires matching NodeType and sort 20")
	}
	if naive != (nodeInfoResponse.Sort == 19) {
		return nil, errors.New("SSPanel NaiveProxy requires matching NodeType and sort 19")
	}
	if masque {
		_, params := parseServerSpec(nodeInfoResponse.RawServerString)
		if params["port"] == "" || params["sni"] == "" {
			return nil, errors.New("MASQUE requires port and sni")
		}
		nodeInfo, err = c.ParseAnyTLSNodeResponse(nodeInfoResponse)
		if err == nil {
			nodeInfo.NodeType = "MASQUE"
			switch params["version"] {
			case "2":
				nodeInfo.TransportProtocol = "tcp"
			case "", "3":
				nodeInfo.TransportProtocol = "udp"
			default:
				return nil, errors.New("invalid MASQUE version, use 2 or 3")
			}
			nodeInfo.AnyTLSConfig = nil
		}
	} else if naive {
		host, params := parseServerSpec(nodeInfoResponse.RawServerString)
		if params["port"] == "" {
			nodeInfoResponse.RawServerString = host + ";port=443"
		}
		nodeInfo, err = c.ParseAnyTLSNodeResponse(nodeInfoResponse)
		if err == nil {
			nodeInfo.NodeType = "NaiveProxy"
			switch params["transport"] {
			case "", "h2":
				nodeInfo.TransportProtocol = "tcp"
			case "h3":
				nodeInfo.TransportProtocol = "udp"
			case "dual":
				nodeInfo.TransportProtocol = "tcp\nudp"
			default:
				return nil, errors.New("invalid NaiveProxy transport (h2, h3, dual)")
			}
			nodeInfo.AnyTLSConfig = nil
			nodeInfo.SNI = params["sni"]
		}
	} else if c.DisableCustomConfig || isExpired {
		if isExpired {
			log.Print("The panel version is expired, it is recommended to update immediately")
		}

		switch c.NodeType {
		case "V2ray":
			nodeInfo, err = c.ParseV2rayNodeResponse(nodeInfoResponse)
		case "Trojan":
			nodeInfo, err = c.ParseTrojanNodeResponse(nodeInfoResponse)
		case "Shadowsocks":
			nodeInfo, err = c.ParseSSNodeResponse(nodeInfoResponse)
		case "Shadowsocks-Plugin":
			nodeInfo, err = c.ParseSSPluginNodeResponse(nodeInfoResponse)
		case "Hysteria2", "Hysteria", "hysteria2", "hysteria":
			nodeInfo, err = c.ParseHysteria2NodeResponse(nodeInfoResponse)
		case "Tuic", "tuic":
			nodeInfo, err = c.ParseTuicNodeResponse(nodeInfoResponse)
		case "AnyTLS", "anytls":
			nodeInfo, err = c.ParseAnyTLSNodeResponse(nodeInfoResponse)
		default:
			return nil, fmt.Errorf("unsupported Node type: %s", c.NodeType)
		}
	} else {
		nodeInfo, err = c.ParseSSPanelNodeInfo(nodeInfoResponse)
		if err != nil {

			return nil, fmt.Errorf("parse node info failed: %s, \nError: %s, \nPlease check the doc of custom_config for help: https://xrayr-project.github.io/XrayR-doc/dui-jie-sspanel/sspanel/sspanel_custom_config", "[redacted]", err)
		}
	}

	if err != nil {

		return nil, fmt.Errorf("parse node info failed: %s, \nError: %s", "[redacted]", err)
	}

	c.eTags.Store("node", res.Header().Get("ETag"))
	return nodeInfo, nil
}

// GetXrayRCertConfig fetches optional global certificate configuration
// (DNS provider, ACME email, DNS-01 env variables) from the panel.
func (c *APIClient) GetXrayRCertConfig() (*api.XrayRCertConfig, error) {
	path := "/mod_mu/nodes/config"
	payload := map[string]string{"type": "xrayr_cert"}

	res, err := c.client.R().
		SetBody(payload).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	cfg := new(api.XrayRCertConfig)
	if err := json.Unmarshal(response.Data, cfg); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(cfg), err)
	}

	return cfg, nil
}

// GetUserList will pull user form ssPanel
func (c *APIClient) GetUserList() (UserList *[]api.UserInfo, err error) {
	c.list.Lock()
	defer c.list.Unlock()
	return c.fetchUsers(false)
}

// Retry a broken delta at most once, without a validator or a delta base.
func (c *APIClient) fetchUsers(retry bool) (*[]api.UserInfo, error) {
	path := "/mod_mu/users"
	started := time.Now()
	res, err := c.listRequest().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Get(path)
	if err == nil && res != nil && (res.StatusCode() == 200 || res.StatusCode() == 304) {
		c.lastLatency.Store(time.Since(started).Milliseconds())
		if at, err := strconv.ParseInt(res.Header().Get("X-Billing-Boundary"), 10, 64); err == nil {
			c.boundary.Store(at)
		}
	}
	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if err == nil && res != nil && res.StatusCode() == 304 {
		if retry || res.Request.Header.Get("If-None-Match") == "" {
			return nil, errors.New("unexpected 304 for full list")
		}
		return nil, errors.New(api.UserNotModified)
	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	var rows []UserResponse
	revision := res.Header().Get("X-List-Revision")
	delta := res.Header().Get("X-List-Delta") == "1"
	if delta {
		if retry || res.Request.Header.Get("X-List-Base") == "" || revision == "" {
			err = errors.New("unexpected delta or missing revision")
		} else {
			rows, err = mergeList(c.list.rows, c.list.revision, response.Data)
		}
		if err != nil && !retry {
			c.InvalidateUsers()
			return c.fetchUsers(true)
		}
	} else {
		err = json.Unmarshal(response.Data, &rows)
		if err == nil && rows == nil {
			err = errors.New("null user list")
		}
	}
	if err != nil {
		c.InvalidateUsers()
		return nil, err
	}
	userList, err := c.ParseUserListResponse(&rows)
	if err != nil {
		c.InvalidateUsers()
		return nil, err
	}
	if !delta {
		c.list.lastFull = time.Now()
	}
	c.list.rows = rows
	c.list.revision = revision
	if res.Header().Get("X-Traffic-Protocol") == "2" {
		c.queueMu.Lock()
		c.durable = true
		if c.lastBatch == 0 {
			c.lastBatch = time.Now().Unix()
		}
		c.queueMu.Unlock()
	}
	c.eTags.Store("users", res.Header().Get("ETag"))
	return userList, nil
}

// ReportNodeStatus reports the node status to the ssPanel
func (c *APIClient) ReportNodeStatus(nodeStatus *api.NodeStatus) (err error) {
	path := fmt.Sprintf("/mod_mu/nodes/%d/info", c.NodeID)
	systemLoad := SystemLoad{
		BackendVersion: versioninfo.Version, Protocol: c.NodeType, Hop: nodeStatus.Hop,
		RealityRequiresMLKEM: nodeStatus.RealityRequiresMLKEM,
		Vless:                nodeStatus.Vless,
		Naive:                nodeStatus.Naive,
		Uptime:               strconv.FormatUint(nodeStatus.Uptime, 10),
		Load:                 fmt.Sprintf("%.2f %.2f %.2f", nodeStatus.CPU/100, nodeStatus.Mem/100, nodeStatus.Disk/100),
	}

	res, err := c.client.R().
		SetBody(systemLoad).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// ReportNodeOnlineUsers reports online user ip
func (c *APIClient) ReportNodeOnlineUsers(onlineUserList *[]api.OnlineUser) error {
	c.access.Lock()
	defer c.access.Unlock()

	reportOnline := make(map[int]int)
	data := make([]OnlineUser, len(*onlineUserList))
	for i, user := range *onlineUserList {
		data[i] = OnlineUser{UID: user.UID, IP: user.IP}
		reportOnline[user.UID]++ // will start from 1 if key doesn’t exist
	}

	postData := &PostData{Data: data}
	path := "/mod_mu/users/aliveip"
	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)

	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	c.LastReportOnline = reportOnline
	c.lastReportAt = time.Now()
	return nil
}

// GetAliveList implements the API interface (not supported by SSPanel)
func (c *APIClient) GetAliveList() (aliveList map[int][]string, err error) {
	return nil, nil
}

// ReportUserTraffic reports the user traffic
func (c *APIClient) ReportUserTraffic(userTraffic *[]api.UserTraffic) error {

	data := make([]UserTraffic, len(*userTraffic))
	for i, traffic := range *userTraffic {
		data[i] = UserTraffic{
			UID:      traffic.UID,
			Upload:   traffic.Upload,
			Download: traffic.Download}
	}
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.durable {
		return c.enqueue(data, time.Now().Unix())
	}
	postData := &PostData{Data: data}
	path := "/mod_mu/users/traffic"
	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)
	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// GetNodeRule will pull the audit rule form ssPanel
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	ruleList := c.LocalRuleList
	path := "/mod_mu/func/detect_rules"
	res, err := c.client.R().
		SetResult(&Response{}).
		SetHeader("If-None-Match", c.validator("rules")).
		ForceContentType("application/json").
		Get(path)

	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if err == nil && res != nil && res.StatusCode() == 304 {
		return nil, errors.New(api.RuleNotModified)
	}

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	ruleListResponse := new([]RuleItem)

	if err := json.Unmarshal(response.Data, ruleListResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(ruleListResponse), err)
	}

	for _, r := range *ruleListResponse {
		pattern, err := common.SafeCompileRegex(r.Content)
		if err != nil {
			log.Printf("Invalid rule regex from panel (ID=%d): %s, skipping", r.ID, err)
			continue
		}
		ruleList = append(ruleList, api.DetectRule{
			ID:      r.ID,
			Pattern: pattern,
		})
	}
	c.eTags.Store("rules", res.Header().Get("ETag"))
	return &ruleList, nil
}

// ReportIllegal reports the user illegal behaviors
func (c *APIClient) ReportIllegal(detectResultList *[]api.DetectResult) error {

	data := make([]IllegalItem, len(*detectResultList))
	for i, r := range *detectResultList {
		data[i] = IllegalItem{
			ID:  r.RuleID,
			UID: r.UID,
			IP:  r.IP,
		}
	}
	postData := &PostData{Data: data}
	path := "/mod_mu/users/detectlog"
	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetBody(postData).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Post(path)
	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}
	return nil
}

// ParseV2rayNodeResponse parse the response for the given node info format
func (c *APIClient) ParseV2rayNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	var enableTLS bool
	var path, host, transportProtocol, serviceName, HeaderType string
	nodeType := c.NodeType
	var header json.RawMessage
	var speedLimit uint64 = 0
	if nodeInfoResponse.RawServerString == "" {
		return nil, fmt.Errorf("no server info in response")
	}
	// nodeInfo.RawServerString = strings.ToLower(nodeInfo.RawServerString)
	serverConf := strings.Split(nodeInfoResponse.RawServerString, ";")

	parsedPort, err := strconv.ParseInt(serverConf[1], 10, 32)
	if err != nil {
		return nil, err
	}
	if parsedPort < 1 || parsedPort > 65535 {
		return nil, fmt.Errorf("invalid port %d: must be between 1 and 65535", parsedPort)
	}
	port16 := uint16(parsedPort)
	port := uint32(port16)

	parsedAlterID, err := strconv.ParseInt(serverConf[2], 10, 16)
	if err != nil {
		return nil, err
	}
	alterID := uint16(parsedAlterID)

	// Compatible with more node types config
	for _, value := range serverConf[3:5] {
		switch value {
		case "tls":
			enableTLS = true
		default:
			if value != "" {
				transportProtocol = value
			}
		}
	}
	extraServerConf := strings.Split(serverConf[5], "|")
	serviceName = ""
	for _, item := range extraServerConf {
		conf := strings.Split(item, "=")
		key := conf[0]
		if key == "" {
			continue
		}
		value := conf[1]
		switch key {
		case "path":
			rawPath := strings.Join(conf[1:], "=") // In case of the path strings contains the "="
			path = rawPath
		case "host":
			host = value
		case "servicename":
			serviceName = value
		case "headerType":
			HeaderType = value
		}
	}
	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}

	if HeaderType != "" {
		headers := map[string]string{"type": HeaderType}
		header, err = json.Marshal(headers)
	}

	if err != nil {
		return nil, fmt.Errorf("marshal Header Type %s into config failed: %s", header, err)
	}

	// Create GeneralNodeInfo
	if c.EnableVless {
		nodeType = "Vless"
	}
	nodeInfo := &api.NodeInfo{
		NodeType:          nodeType,
		NodeID:            c.NodeID,
		Port:              port,
		SpeedLimit:        speedLimit,
		AlterID:           alterID,
		TransportProtocol: transportProtocol,
		EnableTLS:         enableTLS,
		Path:              path,
		Host:              host,
		EnableVless:       c.EnableVless,
		VlessFlow:         c.VlessFlow,
		ServiceName:       serviceName,
		Header:            header,
	}

	return nodeInfo, nil
}

// ParseSSNodeResponse parse the response for the given node info format
func (c *APIClient) ParseSSNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	var port uint32 = 0
	var speedLimit uint64 = 0
	var method string
	path := "/mod_mu/users"
	res, err := c.client.R().
		SetQueryParam("node_id", strconv.Itoa(c.NodeID)).
		SetResult(&Response{}).
		ForceContentType("application/json").
		Get(path)

	response, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	userListResponse := new([]UserResponse)

	if err := json.Unmarshal(response.Data, userListResponse); err != nil {
		return nil, fmt.Errorf("unmarshal %s failed: %s", reflect.TypeOf(userListResponse), err)
	}

	// init server port
	if len(*userListResponse) != 0 {
		port = (*userListResponse)[0].Port
	}

	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}
	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              port,
		SpeedLimit:        speedLimit,
		TransportProtocol: "tcp",
		CypherMethod:      method,
	}

	return nodeInfo, nil
}

// ParseSSPluginNodeResponse parse the response for the given node info format
func (c *APIClient) ParseSSPluginNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	var enableTLS bool
	var path, host, transportProtocol string
	var speedLimit uint64 = 0

	serverConf := strings.Split(nodeInfoResponse.RawServerString, ";")
	parsedPort, err := strconv.ParseInt(serverConf[1], 10, 32)
	if err != nil {
		return nil, err
	}
	port := uint32(parsedPort)
	port = port - 1 // Shadowsocks-Plugin requires two ports, one for ss the other for other stream protocol
	if port <= 0 {
		return nil, fmt.Errorf("Shadowsocks-Plugin listen port must bigger than 1")
	}
	// Compatible with more node types config
	for _, value := range serverConf[3:5] {
		switch value {
		case "tls":
			enableTLS = true
		case "ws":
			transportProtocol = "ws"
		case "obfs":
			transportProtocol = "tcp"
		}
	}

	extraServerConf := strings.Split(serverConf[5], "|")
	for _, item := range extraServerConf {
		conf := strings.Split(item, "=")
		key := conf[0]
		if key == "" {
			continue
		}
		value := conf[1]
		switch key {
		case "path":
			rawPath := strings.Join(conf[1:], "=") // In case of the path strings contains the "="
			path = rawPath
		case "host":
			host = value
		}
	}
	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}

	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              port,
		SpeedLimit:        speedLimit,
		TransportProtocol: transportProtocol,
		EnableTLS:         enableTLS,
		Path:              path,
		Host:              host,
	}

	return nodeInfo, nil
}

// ParseTrojanNodeResponse parse the response for the given node info format
func (c *APIClient) ParseTrojanNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	// 域名或IP;port=连接端口#偏移端口|host=xx
	// gz.aaa.com;port=443#12345|host=hk.aaa.com
	var p, host, outsidePort, insidePort, transportProtocol, serviceName string
	var speedLimit uint64 = 0

	if nodeInfoResponse.RawServerString == "" {
		return nil, fmt.Errorf("no server info in response")
	}
	if result := firstPortRe.FindStringSubmatch(nodeInfoResponse.RawServerString); len(result) > 1 {
		outsidePort = result[1]
	}
	if result := secondPortRe.FindStringSubmatch(nodeInfoResponse.RawServerString); len(result) > 1 {
		insidePort = result[1]
	}
	if result := hostRe.FindStringSubmatch(nodeInfoResponse.RawServerString); len(result) > 1 {
		host = result[1]
	}

	if insidePort != "" {
		p = insidePort
	} else {
		p = outsidePort
	}

	parsedPort, err := strconv.ParseInt(p, 10, 32)
	if err != nil {
		return nil, err
	}
	if parsedPort < 1 || parsedPort > 65535 {
		return nil, fmt.Errorf("invalid port %d: must be between 1 and 65535", parsedPort)
	}
	port16 := uint16(parsedPort)
	port := uint32(port16)

	serverConf := strings.Split(nodeInfoResponse.RawServerString, ";")
	extraServerConf := strings.Split(serverConf[1], "|")
	transportProtocol = "tcp"
	serviceName = ""
	for _, item := range extraServerConf {
		conf := strings.Split(item, "=")
		key := conf[0]
		if key == "" {
			continue
		}
		value := conf[1]
		switch key {
		case "grpc":
			transportProtocol = "grpc"
		case "servicename":
			serviceName = value
		}
	}

	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}
	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              port,
		SpeedLimit:        speedLimit,
		TransportProtocol: transportProtocol,
		EnableTLS:         true,
		Host:              host,
		ServiceName:       serviceName,
	}

	return nodeInfo, nil
}

func parseServerSpec(raw string) (string, map[string]string) {
	host := ""
	params := map[string]string{}
	parts := strings.SplitN(raw, ";", 2)
	if len(parts) > 0 {
		host = strings.TrimSpace(parts[0])
	}
	if len(parts) < 2 {
		return host, params
	}
	for _, item := range strings.Split(parts[1], "|") {
		if item == "" {
			continue
		}
		kv := strings.SplitN(item, "=", 2)
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		if key == "" {
			continue
		}
		val := ""
		if len(kv) == 2 {
			val = strings.TrimSpace(kv[1])
		}
		params[key] = val
	}
	return host, params
}

func parseBoolString(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseIntString(v string, defaultVal int) int {
	if v == "" {
		return defaultVal
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return defaultVal
	}
	return n
}

func (c *APIClient) parseNodePort(nodeInfoResponse *NodeInfoResponse) (uint32, error) {
	_, params := parseServerSpec(nodeInfoResponse.RawServerString)
	if p, ok := params["port"]; ok && p != "" {
		if strings.Contains(p, "#") {
			portParts := strings.SplitN(p, "#", 2)
			p = portParts[1]
		}
		parsedPort, err := strconv.ParseInt(p, 10, 32)
		if err == nil && parsedPort >= 1 && parsedPort <= 65535 {
			return uint32(uint16(parsedPort)), nil
		}
	}
	if nodeInfoResponse.RawServerString == "" {
		return 0, errors.New("no server info in response")
	}
	if result := secondPortRe.FindStringSubmatch(nodeInfoResponse.RawServerString); len(result) > 1 {
		parsedPort, err := strconv.ParseInt(result[1], 10, 32)
		if err == nil && parsedPort >= 1 && parsedPort <= 65535 {
			return uint32(uint16(parsedPort)), nil
		}
	}
	if result := firstPortRe.FindStringSubmatch(nodeInfoResponse.RawServerString); len(result) > 1 {
		parsedPort, err := strconv.ParseInt(result[1], 10, 32)
		if err != nil {
			return 0, err
		}
		if parsedPort < 1 || parsedPort > 65535 {
			return 0, fmt.Errorf("invalid port %d: must be between 1 and 65535", parsedPort)
		}
		return uint32(uint16(parsedPort)), nil
	}
	return 0, errors.New("no port info in response")
}

func (c *APIClient) ParseHysteria2NodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	port, err := c.parseNodePort(nodeInfoResponse)
	if err != nil {
		return nil, err
	}
	host, params := parseServerSpec(nodeInfoResponse.RawServerString)
	var speedLimit uint64
	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}
	ports := params["mport"]
	if ports == "" {
		ports = params["ports"]
	}
	ports = strings.ReplaceAll(strings.ReplaceAll(ports, ":", "-"), " ", "")
	return &api.NodeInfo{NodeType: "Hysteria2", NodeID: c.NodeID, Port: port, SpeedLimit: speedLimit, TransportProtocol: "udp", Host: host, SNI: params["sni"], EnableTLS: true, Hysteria2Config: &api.Hysteria2Config{ManagedHops: true, PortHopEnabled: ports != "" && params["port_hop_enable"] == "1", PortHopPorts: ports, Obfs: params["obfs"], ObfsPassword: params["obfs_password"], UpMbps: parseIntString(params["upmbps"], 0), DownMbps: parseIntString(params["downmbps"], 0), IgnoreClientBandwidth: parseBoolString(params["ignore_client_bandwidth"])}}, nil
}

func (c *APIClient) ParseTuicNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	port, err := c.parseNodePort(nodeInfoResponse)
	if err != nil {
		return nil, err
	}
	host, params := parseServerSpec(nodeInfoResponse.RawServerString)
	var speedLimit uint64
	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}
	alpn := []string{}
	if rawALPN := strings.TrimSpace(params["alpn"]); rawALPN != "" {
		for _, item := range strings.Split(rawALPN, ",") {
			item = strings.TrimSpace(item)
			if item != "" {
				alpn = append(alpn, item)
			}
		}
	}
	return &api.NodeInfo{NodeType: "Tuic", NodeID: c.NodeID, Port: port, SpeedLimit: speedLimit, TransportProtocol: "udp", Host: host, SNI: params["sni"], EnableTLS: true, TuicConfig: &api.TuicConfig{CongestionControl: params["congestion_control"], UDPRelayMode: params["udp_relay_mode"], ZeroRTTHandshake: parseBoolString(params["zero_rtt_handshake"]), ALPN: alpn}}, nil
}

func (c *APIClient) ParseAnyTLSNodeResponse(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	port, err := c.parseNodePort(nodeInfoResponse)
	if err != nil {
		return nil, err
	}
	host, params := parseServerSpec(nodeInfoResponse.RawServerString)
	var speedLimit uint64
	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}
	return &api.NodeInfo{NodeType: "AnyTLS", NodeID: c.NodeID, Port: port, SpeedLimit: speedLimit, TransportProtocol: "tcp", Host: host, SNI: params["sni"], EnableTLS: true, AnyTLSConfig: &api.AnyTLSConfig{}}, nil
}

// ParseUserListResponse parse the response for the given node info format
func (c *APIClient) ParseUserListResponse(userInfoResponse *[]UserResponse) (*[]api.UserInfo, error) {
	c.access.Lock()
	defer c.access.Unlock()

	// SSPanel can keep historical alive_ip records for a while.
	// If this backend hasn't reported online users recently, clear local
	// carry-over counts to avoid "always online" behavior.
	const lastOnlineTTL = 2 * time.Minute
	if !c.lastReportAt.IsZero() && time.Since(c.lastReportAt) > lastOnlineTTL {
		c.LastReportOnline = make(map[int]int)
		c.lastReportAt = time.Time{}
	}

	var deviceLimit, localDeviceLimit = 0, 0
	var speedLimit uint64 = 0
	var userList []api.UserInfo
	for _, user := range *userInfoResponse {
		if c.DeviceLimit > 0 {
			deviceLimit = c.DeviceLimit
		} else {
			deviceLimit = user.DeviceLimit
		}

		// If there is still device available, add the user
		if deviceLimit > 0 && user.AliveIP > 0 {
			lastOnline := 0
			if user.LocalIP != nil {
				lastOnline = *user.LocalIP
			} else if v, ok := c.LastReportOnline[user.ID]; ok {
				lastOnline = v
			}
			// If there are any available device.
			if localDeviceLimit = deviceLimit - user.AliveIP + lastOnline; localDeviceLimit > 0 {
				deviceLimit = localDeviceLimit
				// If this backend server has reported any user in the last reporting period.
			} else if lastOnline > 0 {
				deviceLimit = min(lastOnline, deviceLimit)
				// Remove this user.
			} else {
				continue
			}
		}

		if c.SpeedLimit > 0 {
			speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
		} else {
			speedLimit = uint64((user.SpeedLimit * 1000000) / 8)
		}
		userList = append(userList, api.UserInfo{
			UID:         user.ID,
			UUID:        user.UUID,
			Passwd:      user.Passwd,
			SpeedLimit:  speedLimit,
			DeviceLimit: deviceLimit,
			Port:        user.Port,
			Method:      user.Method,
		})
	}

	return &userList, nil
}

// ParseSSPanelNodeInfo parse the response for the given node info format
// Only available for SSPanel version >= 2021.11
func (c *APIClient) ParseSSPanelNodeInfo(nodeInfoResponse *NodeInfoResponse) (*api.NodeInfo, error) {
	var (
		speedLimit                            uint64 = 0
		enableTLS, enableVless, enableREALITY bool
		alterID                               uint16 = 0
		transportProtocol                     string
		nodeType                              = c.NodeType
	)

	// Check if custom_config is null
	if len(nodeInfoResponse.CustomConfig) == 0 {
		return nil, errors.New("custom_config is empty, disable custom config")
	}

	nodeConfig := new(CustomConfig)
	err := json.Unmarshal(nodeInfoResponse.CustomConfig, nodeConfig)
	if err != nil {
		return nil, fmt.Errorf("custom_config format error: %v", err)
	}

	if c.SpeedLimit > 0 {
		speedLimit = uint64((c.SpeedLimit * 1000000) / 8)
	} else {
		speedLimit = uint64((nodeInfoResponse.SpeedLimit * 1000000) / 8)
	}

	parsedPort, err := strconv.ParseInt(nodeConfig.OffsetPortNode, 10, 32)
	if err != nil {
		return nil, err
	}
	if parsedPort < 1 || parsedPort > 65535 {
		return nil, fmt.Errorf("invalid port %d: must be between 1 and 65535", parsedPort)
	}

	port16 := uint16(parsedPort)
	port := uint32(port16)

	switch c.NodeType {
	case "Shadowsocks":
		transportProtocol = "tcp"
	case "V2ray":
		transportProtocol = nodeConfig.Network

		tlsType := strings.ToLower(nodeConfig.Security)
		if tlsType == "tls" || tlsType == "xtls" {
			enableTLS = true
		}
		if tlsType == "reality" {
			enableREALITY = true
			enableVless = true
		}

		if nodeConfig.EnableREALITY {
			enableREALITY = true
		}

		if nodeConfig.EnableVless == "1" || strings.EqualFold(nodeConfig.EnableVless, "true") {
			enableVless = true
		}
		if enableREALITY && enableVless {
			nodeType = "Vless"
		}
	case "Trojan":
		enableTLS = true
		transportProtocol = "tcp"

		// Select transport protocol
		if nodeConfig.Network != "" {
			transportProtocol = nodeConfig.Network // try to read transport protocol from config
		}
	}

	if transportProtocol == "" {
		transportProtocol = "tcp"
	}

	// parse reality config
	realityConfig := new(api.REALITYConfig)
	if nodeConfig.RealityOpts != nil {
		r := nodeConfig.RealityOpts
		proxyVer := r.ProxyProtocolVer
		if proxyVer == 0 {
			proxyVer = nodeConfig.ProxyProtocolVer
		}
		realityConfig = &api.REALITYConfig{
			Dest:             r.Dest,
			ProxyProtocolVer: proxyVer,
			ServerNames:      r.ServerNames,
			PrivateKey:       r.PrivateKey,
			MinClientVer:     r.MinClientVer,
			MaxClientVer:     r.MaxClientVer,
			MaxTimeDiff:      r.MaxTimeDiff,
			ShortIds:         r.ShortIds,
		}
	}

	sni := nodeConfig.Sni
	if sni == "" {
		if nodeConfig.ServerName != "" {
			sni = nodeConfig.ServerName
		} else {
			sni = nodeConfig.Host
		}
	}

	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:            nodeType,
		NodeID:              c.NodeID,
		Port:                port,
		SpeedLimit:          speedLimit,
		AlterID:             alterID,
		TransportProtocol:   transportProtocol,
		Host:                nodeConfig.Host,
		SNI:                 sni,
		Path:                nodeConfig.Path,
		EnableTLS:           enableTLS,
		EnableVless:         enableVless,
		VlessFlow:           nodeConfig.Flow,
		CypherMethod:        nodeConfig.Method,
		ServerKey:           nodeConfig.ServerKey,
		ServiceName:         nodeConfig.Servicename,
		Header:              nodeConfig.Header,
		EnableREALITY:       enableREALITY,
		REALITYConfig:       realityConfig,
		AcceptProxyProtocol: nodeConfig.EnableProxyProtocol,
		ProxyProtocolVer:    nodeConfig.ProxyProtocolVer,
		// XHTTP bypass CDN fields
		XHTTPMode:           nodeConfig.XHTTPMode,
		XHTTPExtra:          nodeConfig.XHTTPExtra,
		XPaddingBytes:       nodeConfig.XPaddingBytes,
		XPaddingObfsMode:    nodeConfig.XPaddingObfsMode,
		XPaddingKey:         nodeConfig.XPaddingKey,
		XPaddingHeader:      nodeConfig.XPaddingHeader,
		XPaddingPlacement:   nodeConfig.XPaddingPlacement,
		XPaddingMethod:      nodeConfig.XPaddingMethod,
		UplinkHTTPMethod:    nodeConfig.UplinkHTTPMethod,
		SessionPlacement:    nodeConfig.SessionPlacement,
		SessionKey:          nodeConfig.SessionKey,
		SeqPlacement:        nodeConfig.SeqPlacement,
		SeqKey:              nodeConfig.SeqKey,
		UplinkDataPlacement: nodeConfig.UplinkDataPlacement,
		UplinkDataKey:       nodeConfig.UplinkDataKey,
		UplinkChunkSize:     nodeConfig.UplinkChunkSize,
		NoGRPCHeader:        nodeConfig.NoGRPCHeader,
		NoSSEHeader:         nodeConfig.NoSSEHeader,
	}

	return nodeInfo, nil
}

// compareVersion, version1 > version2 return 1, version1 < version2 return -1, 0 means equal
func compareVersion(version1, version2 string) int {
	n, m := len(version1), len(version2)
	i, j := 0, 0
	for i < n || j < m {
		x := 0
		for ; i < n && version1[i] != '.'; i++ {
			x = x*10 + int(version1[i]-'0')
		}
		i++ // jump dot
		y := 0
		for ; j < m && version2[j] != '.'; j++ {
			y = y*10 + int(version2[j]-'0')
		}
		j++ // jump dot
		if x > y {
			return 1
		}
		if x < y {
			return -1
		}
	}
	return 0
}
