package anytls

import (
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/serverstatus"
)

func (s *AnyTLSService) syncUsers(userInfo *[]api.UserInfo) {
	if userInfo == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	newUsers := make(map[string]userRecord, len(*userInfo))
	authUsers := make([]option.AnyTLSUser, 0, len(*userInfo)*2)
	newRateLimiters := make(map[string]*rate.Limiter)

	var nodeLimit uint64
	if s.nodeInfo != nil {
		nodeLimit = s.nodeInfo.SpeedLimit
	}

	for _, u := range *userInfo {
		keys := []string{u.UUID, u.Passwd}
		if s.naive || s.masque {
			if u.UUID == "" || u.UID <= 0 {
				continue
			}
			kind := "naive"
			if s.masque {
				kind = "masque"
			}
			cred := endpointUser(kind, u.UUID)
			authUsers = append(authUsers, cred)
			keys = []string{cred.Name}
		}
		rec := userRecord{
			UID:         u.UID,
			Email:       u.Email,
			DeviceLimit: u.DeviceLimit,
			SpeedLimit:  u.SpeedLimit,
		}

		limit := determineRate(nodeLimit, u.SpeedLimit)
		var limiter *rate.Limiter
		if limit > 0 {
			// Try to reuse an existing limiter if present.
			for _, k := range keys {
				if k == "" {
					continue
				}
				if old, ok := s.rateLimiters[k]; ok && old != nil {
					old.SetLimit(rate.Limit(limit))
					old.SetBurst(int(limit))
					limiter = old
					break
				}
			}
			if limiter == nil {
				limiter = rate.NewLimiter(rate.Limit(limit), int(limit))
			}
		}

		for _, k := range keys {
			if k == "" {
				continue
			}
			if _, ok := newUsers[k]; !ok {
				newUsers[k] = rec
			}
			if limiter != nil {
				newRateLimiters[k] = limiter
			}
			if _, ok := s.traffic[k]; !ok {
				s.traffic[k] = &userTraffic{UID: u.UID}
			}
		}

		if s.naive || s.masque {
			continue
		}
		if u.UUID != "" {
			authUsers = append(authUsers, option.AnyTLSUser{
				Name:     u.UUID,
				Password: u.UUID,
			})
		}
		if u.Passwd != "" && u.Passwd != u.UUID {
			authUsers = append(authUsers, option.AnyTLSUser{
				Name:     u.Passwd,
				Password: u.Passwd,
			})
		}
	}

	s.users = newUsers
	sort.Slice(authUsers, func(i, j int) bool {
		if authUsers[i].Name == authUsers[j].Name {
			return authUsers[i].Password < authUsers[j].Password
		}
		return authUsers[i].Name < authUsers[j].Name
	})
	s.authUsers = authUsers
	s.rateLimiters = newRateLimiters

	for uuid := range s.onlineIPs {
		if _, ok := newUsers[uuid]; !ok {
			delete(s.onlineIPs, uuid)
		}
	}
	// Clean ipLastActive records for removed users
	for uuid := range s.ipLastActive {
		if _, ok := newUsers[uuid]; !ok {
			delete(s.ipLastActive, uuid)
		}
	}
}

func (s *AnyTLSService) addTraffic(uuid string, up, down int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	t, ok := s.traffic[uuid]
	if !ok {
		t = &userTraffic{}
		s.traffic[uuid] = t
	}
	t.Upload += up
	t.Download += down

	// Note: We don't update onlineIPs here because we don't have the IP address.
	// The IP is updated in Read/Write methods via updateOnlineIP().
}

func (s *AnyTLSService) allowConnection(uuid, ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	user, ok := s.users[uuid]
	if !ok {
		return false
	}

	host := ip
	if host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	if host == "" {
		host = "unknown"
	}

	ips, ok := s.onlineIPs[uuid]
	if !ok {
		ips = make(map[string]struct{})
		s.onlineIPs[uuid] = ips
	}

	// Initialize ipLastActive map for this user if not exists
	activeMap, ok := s.ipLastActive[uuid]
	if !ok {
		activeMap = make(map[string]time.Time)
		s.ipLastActive[uuid] = activeMap
	}

	if _, exists := ips[host]; !exists {
		if user.DeviceLimit > 0 && len(ips) >= user.DeviceLimit {
			s.logger.WithFields(log.Fields{
				"uid":         user.UID,
				"deviceLimit": user.DeviceLimit,
				"remote":      ip,
			}).Warn("AnyTLS user exceeded device limit")
			return false
		}
		ips[host] = struct{}{}
	}

	// Update last active time for this IP
	activeMap[host] = time.Now()

	return true
}

// updateOnlineIP re-adds an IP to the onlineIPs map and updates its last active time.
// This is called on every traffic event to ensure active connections are tracked
// even after collectUsage() clears the maps (similar to traditional Xray protocols).
func (s *AnyTLSService) updateOnlineIP(uuid string, addr net.Addr) {
	if addr == nil {
		return
	}

	remote := addr.String()
	host := remote
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Re-add IP to onlineIPs (in case it was cleared by collectUsage)
	if ipSet, exists := s.onlineIPs[uuid]; exists {
		ipSet[host] = struct{}{}
	} else {
		s.onlineIPs[uuid] = map[string]struct{}{host: {}}
	}

	// Update last active time
	if activeMap, exists := s.ipLastActive[uuid]; exists {
		activeMap[host] = time.Now()
	} else {
		s.ipLastActive[uuid] = map[string]time.Time{host: time.Now()}
	}
}

func (s *AnyTLSService) collectUsage() ([]api.UserTraffic, []api.OnlineUser, map[string]userTraffic) {
	return s.takeSample(true)
}
func (s *AnyTLSService) takeSample(includeOnline bool) ([]api.UserTraffic, []api.OnlineUser, map[string]userTraffic) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snapshot := make(map[string]userTraffic)
	var uts []api.UserTraffic
	for uuid, t := range s.traffic {
		user, ok := s.users[uuid]
		if !ok {
			if (!s.naive && !s.masque) || t.UID == 0 {
				continue
			}
			// Retain bytes accrued between the last sample and UUID rotation.
			user.UID = t.UID
			if t.Upload == 0 && t.Download == 0 {
				delete(s.traffic, uuid)
			}
		}
		if t.Upload == 0 && t.Download == 0 {
			continue
		}
		snapshot[uuid] = *t
		uts = append(uts, api.UserTraffic{
			UID:      user.UID,
			Email:    user.Email,
			Upload:   t.Upload,
			Download: t.Download,
		})
		t.Upload = 0
		t.Download = 0
	}

	// Collect online users before clearing
	// This mimics the behavior of traditional Xray protocols (VMess/VLESS/Trojan)
	if !includeOnline {
		return uts, nil, snapshot
	}
	var online []api.OnlineUser
	for uuid, ipSet := range s.onlineIPs {
		user, ok := s.users[uuid]
		if !ok {
			continue
		}
		for ip := range ipSet {
			online = append(online, api.OnlineUser{UID: user.UID, IP: ip})
		}
	}

	// Naive tracks the lifetime of each HTTP/2 or HTTP/3 stream, including idle streams.
	if s.naive {
		return uts, online, snapshot
	}
	// Clear online IPs and last active tracking after collection
	// This prevents zombie connections from accumulating over time
	// Similar to limiter.GetOnlineDevice() which calls inboundInfo.UserOnlineIP.Delete(email)
	// Only IPs that are actively used in the next reporting cycle will be tracked again
	s.onlineIPs = make(map[string]map[string]struct{})
	s.ipLastActive = make(map[string]map[string]time.Time)

	return uts, online, snapshot
}

func (s *AnyTLSService) restoreTraffic(snapshot map[string]userTraffic) {
	if len(snapshot) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for uuid, snap := range snapshot {
		counter, ok := s.traffic[uuid]
		if !ok || counter == nil {
			counter = &userTraffic{UID: snap.UID}
			s.traffic[uuid] = counter
		}
		counter.Upload += snap.Upload
		counter.Download += snap.Download
	}
}

func (s *AnyTLSService) userMonitor() error {
	s.monitorMu.Lock()
	defer s.monitorMu.Unlock()
	if time.Since(s.startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}

	// Account for the outgoing credentials even if the next user pull fails.
	userTraffic, onlineUsers, snapshot := s.collectUsage()
	if len(userTraffic) > 0 && !s.config.DisableUploadTraffic {
		if err := s.apiClient.ReportUserTraffic(&userTraffic); err != nil {
			s.logger.Print(err)
			// Restore counters so traffic is not lost and can be retried.
			s.restoreTraffic(snapshot)
		}
	}
	if len(userTraffic) == 0 {
		if client, ok := s.apiClient.(interface{ FlushPending() }); ok {
			client.FlushPending()
		}
	}
	CPU, Mem, Disk, Uptime, statusErr := serverstatus.GetSystemInfo()
	if statusErr != nil {
		s.logger.Print(statusErr)
	} else {
		status := &api.NodeStatus{CPU: CPU, Mem: Mem, Disk: Disk, Uptime: Uptime}
		if s.naive {
			status.Naive = &api.NaiveMetrics{H2: s.naiveH2.Load(), H3: s.naiveH3.Load(), Expires: s.naiveExpires.Load()}
		}
		if err := s.apiClient.ReportNodeStatus(status); err != nil {
			s.logger.Print(err)
		}
	}

	usersChanged := true
	newUserInfo, err := s.apiClient.GetUserList()
	if err != nil {
		if err.Error() == api.UserNotModified {
			usersChanged = false
		} else {
			s.logger.Print(err)
			return nil
		}
	}
	if usersChanged {
		old := s.authUsers
		s.syncUsers(newUserInfo)
		if !reflect.DeepEqual(old, s.authUsers) {
			s.authDirty = true
		}
	}
	if s.authDirty {
		var applyErr error
		if s.naive && s.box != nil {
			applyErr = s.refreshNaive()
		} else {
			applyErr = s.reloadNode(s.nodeInfo)
		}
		if err := applyErr; err != nil {
			s.logger.Print(err)
		} else {
			s.authDirty = false
		}
	}
	if !s.authDirty {
		api.ConfirmUsers(s.apiClient)
	}

	// Check Rule
	if !s.config.DisableGetRule && s.rules != nil {
		if ruleList, err := s.apiClient.GetNodeRule(); err != nil {
			if err.Error() != api.RuleNotModified {
				s.logger.Printf("Get rule list filed: %s", err)
			}
		} else if ruleList != nil {
			if err := s.rules.UpdateRule(s.tag, *ruleList); err != nil {
				s.logger.Print(err)
			}
		}
	}

	shouldReportEmpty := strings.Contains(fmt.Sprintf("%T", s.apiClient), "sspanel.APIClient")
	if len(onlineUsers) > 0 || shouldReportEmpty {
		if err := s.apiClient.ReportNodeOnlineUsers(&onlineUsers); err != nil {
			s.logger.Print(err)
		} else if len(onlineUsers) == 0 && shouldReportEmpty {
			s.logger.Debug("Report empty aliveip list to SSPanel for offline cleanup")
		}
	}

	// Report Illegal user
	if s.rules != nil {
		if detectResult, err := s.rules.GetDetectResult(s.tag); err != nil {
			s.logger.Print(err)
		} else if len(*detectResult) > 0 {
			if err := s.apiClient.ReportIllegal(detectResult); err != nil {
				s.logger.Print(err)
			} else {
				s.logger.Printf("Report %d illegal behaviors", len(*detectResult))
			}
		}
	}

	return nil
}

// nodeMonitor watches for AnyTLS node configuration changes from the panel
// (port, TLS/SNI, AnyTLS-specific options, etc.) and hot-reloads the sing-box
// instance when a change is detected.
func (s *AnyTLSService) nodeMonitor() error {
	s.monitorMu.Lock()
	defer s.monitorMu.Unlock()
	if time.Since(s.startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}

	nodeInfo, err := s.apiClient.GetNodeInfo()
	if err != nil {
		if err.Error() == api.NodeNotModified {
			return nil
		}
		s.logger.Print(err)
		return nil
	}

	if nodeInfo == nil || !s.supports(nodeInfo.NodeType) {
		if s.logger != nil {
			if nodeInfo == nil {
				s.logger.Warn("AnyTLS node monitor: unexpected node info: <nil>")
			} else {
				s.logger.Warnf("AnyTLS node monitor: unexpected node info: type=%s id=%d", nodeInfo.NodeType, nodeInfo.NodeID)
			}
		}
		return nil
	}

	// Same as TUIC/Hysteria2: protect against noisy panel-side metadata updates
	// that change the ETag without altering the actual AnyTLS node configuration
	// by skipping reload when the effective NodeInfo is unchanged.
	if s.nodeInfo != nil && reflect.DeepEqual(s.nodeInfo, nodeInfo) {
		return nil
	}

	if err := s.reloadNode(nodeInfo); err != nil {
		s.logger.Printf("AnyTLS node reload failed: %v", err)
	}

	return nil
}

func determineRate(nodeLimit, userLimit uint64) (limit uint64) {
	if nodeLimit == 0 || userLimit == 0 {
		if nodeLimit > userLimit {
			return nodeLimit
		} else if nodeLimit < userLimit {
			return userLimit
		}
		return 0
	}

	if nodeLimit > userLimit {
		return userLimit
	} else if nodeLimit < userLimit {
		return nodeLimit
	}
	return nodeLimit
}

func (s *AnyTLSService) updateOnlineIPSimple(uuid, host string) {
	if host == "" || uuid == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Re-add IP to onlineIPs (in case it was cleared by collectUsage)
	if ipSet, exists := s.onlineIPs[uuid]; exists {
		ipSet[host] = struct{}{}
	} else {
		s.onlineIPs[uuid] = map[string]struct{}{host: {}}
	}

	// Update last active time
	if activeMap, exists := s.ipLastActive[uuid]; exists {
		activeMap[host] = time.Now()
	} else {
		s.ipLastActive[uuid] = map[string]time.Time{host: time.Now()}
	}
}

func (s *AnyTLSService) checkpoint() error {
	s.monitorMu.Lock()
	defer s.monitorMu.Unlock()
	journal, ok := s.apiClient.(api.TrafficJournal)
	if !ok || s.config == nil || s.config.DisableUploadTraffic || !journal.Durable() {
		return nil
	}
	at := time.Now().Unix()
	rows, _, snapshot := s.takeSample(false)
	if err := journal.Checkpoint(rows, at); err != nil {
		s.restoreTraffic(snapshot)
		s.logger.Print(err)
		return err
	}
	return nil
}
