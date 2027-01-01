package anytls

import (
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common/task"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/rule"
	"github.com/Mtoly/XrayRP/service"
	"github.com/Mtoly/XrayRP/service/controller"
)

var _ service.Service = (*AnyTLSService)(nil)

func New(apiClient api.API, cfg *controller.Config) *AnyTLSService {
	clientInfo := apiClient.Describe()
	logger := log.NewEntry(log.StandardLogger()).WithFields(log.Fields{
		"Host": clientInfo.APIHost,
		"ID":   clientInfo.NodeID,
	})
	return &AnyTLSService{
		apiClient:    apiClient,
		masque:       strings.EqualFold(clientInfo.NodeType, "MASQUE"),
		naive:        strings.EqualFold(clientInfo.NodeType, "NaiveProxy") || strings.EqualFold(clientInfo.NodeType, "Naive"),
		activeNaive:  make(map[*connCounter]struct{}),
		config:       cfg,
		logger:       logger,
		rules:        rule.New(),
		users:        make(map[string]userRecord),
		traffic:      make(map[string]*userTraffic),
		onlineIPs:    make(map[string]map[string]struct{}),
		ipLastActive: make(map[string]map[string]time.Time),
	}
}

func (s *AnyTLSService) supports(kind string) bool {
	if s.masque {
		return kind == "MASQUE"
	}
	if s.naive {
		return kind == "NaiveProxy"
	}
	return kind == "AnyTLS"
}

func (s *AnyTLSService) Start() error {
	s.clientInfo = s.apiClient.Describe()

	nodeInfo, err := s.apiClient.GetNodeInfo()
	if err != nil {
		return err
	}
	if nodeInfo == nil || !s.supports(nodeInfo.NodeType) {
		return fmt.Errorf("unexpected node type for %s", s.clientInfo.NodeType)
	}
	if nodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}
	if s.config == nil || s.config.CertConfig == nil {
		return fmt.Errorf("CertConfig is required for %s", nodeInfo.NodeType)
	}
	if !s.naive && !s.masque && nodeInfo.AnyTLSConfig == nil {
		nodeInfo.AnyTLSConfig = &api.AnyTLSConfig{}
	}

	s.nodeInfo = nodeInfo
	// Ensure tag is unique per AnyTLS node by embedding NodeID so that
	// online-user and audit data do not mix across nodes sharing the
	// same IP/port combination.
	s.tag = fmt.Sprintf("%s_%s_%d_%d", s.nodeInfo.NodeType, s.config.ListenIP, s.nodeInfo.Port, s.nodeInfo.NodeID)
	s.startAt = time.Now()
	s.inboundTag = s.tag

	userInfo, err := s.apiClient.GetUserList()
	if err != nil {
		return err
	}
	s.syncUsers(userInfo)

	// Initial rule list.
	if !s.config.DisableGetRule && s.rules != nil {
		if ruleList, err := s.apiClient.GetNodeRule(); err != nil {
			s.logger.Printf("Get rule list filed: %s", err)
		} else if ruleList != nil {
			if err := s.rules.UpdateRule(s.tag, *ruleList); err != nil {
				s.logger.Print(err)
			}
		}
	}

	boxInstance, _, err := s.buildSingBox()
	if err != nil {
		return err
	}
	s.box = boxInstance

	if err := boxInstance.Start(); err != nil {
		_ = boxInstance.Close()
		s.box = nil
		return err
	}
	api.ConfirmUsers(s.apiClient)
	s.clock.Start(s.apiClient, s.config.UpdatePeriodic, s.checkpoint)
	interval := time.Duration(s.config.UpdatePeriodic) * time.Second
	s.tasks = []periodicTask{
		{
			tag: s.tag,
			Periodic: &task.Periodic{
				Interval: interval,
				Execute:  api.Stagger(s.apiClient.Describe().NodeID, s.config.UpdatePeriodic, s.userMonitor),
			},
		},
		{
			tag: "node monitor",
			Periodic: &task.Periodic{
				Interval: interval,
				Execute:  api.Stagger(s.apiClient.Describe().NodeID, s.config.UpdatePeriodic, s.nodeMonitor),
			},
		},
	}

	if s.nodeInfo.EnableTLS {
		s.tasks = append(s.tasks, periodicTask{
			tag: "cert monitor",
			Periodic: &task.Periodic{
				Interval: time.Duration(s.config.UpdatePeriodic) * time.Second * 60,
				Execute:  s.certMonitor,
			},
		})
	}

	for _, t := range s.tasks {
		go t.Start()
	}

	s.logger.Infof("%s node started on %s:%d (sing-box %s)", nodeInfo.NodeType, s.config.ListenIP, s.nodeInfo.Port, getSingBoxVersion())
	return nil
}

func (s *AnyTLSService) Close() error {
	s.clock.Stop()
	for _, t := range s.tasks {
		if t.Periodic != nil {
			t.Periodic.Close()
		}
	}
	s.tasks = nil
	defer func() { _ = s.checkpoint() }()
	if s.box != nil {
		return s.box.Close()
	}
	return nil
}

// reloadNode replaces in-memory node information and rebuilds the underlying
// sing-box AnyTLS instance so that changes from the panel (port, TLS/SNI,
// padding options, etc.) and renewed certificates take effect without
// restarting the whole XrayR process.
func (s *AnyTLSService) reloadNode(nodeInfo *api.NodeInfo) error {
	if nodeInfo == nil {
		return nil
	}
	if !s.supports(nodeInfo.NodeType) {
		return fmt.Errorf("AnyTLSService reloadNode: unexpected node type %s", nodeInfo.NodeType)
	}
	if nodeInfo.Port == 0 {
		return errors.New("server port must > 0")
	}
	if s.config == nil || s.config.CertConfig == nil {
		return fmt.Errorf("CertConfig is required for %s", nodeInfo.NodeType)
	}
	if !s.naive && !s.masque && nodeInfo.AnyTLSConfig == nil {
		nodeInfo.AnyTLSConfig = &api.AnyTLSConfig{}
	}

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	oldInfo := s.nodeInfo
	s.nodeInfo = nodeInfo

	// Keep CertDomain in sync with the panel SNI when originally derived from
	// SNI/Host.
	if s.config.CertConfig != nil && s.nodeInfo.EnableTLS && !s.nodeInfo.EnableREALITY {
		sni := s.nodeInfo.SNI
		if sni == "" {
			sni = s.nodeInfo.Host
		}
		if sni != "" {
			cert := s.config.CertConfig
			var oldSNI, oldHost string
			if oldInfo != nil {
				oldSNI = oldInfo.SNI
				oldHost = oldInfo.Host
			}
			switch cert.CertMode {
			case "file":
				if cert.CertFile == "" && cert.KeyFile == "" {
					cert.CertDomain = sni
					cert.CertFile = "/etc/XrayR/cert/" + sni + ".cert"
					cert.KeyFile = "/etc/XrayR/cert/" + sni + ".key"
				} else if cert.CertDomain == "" || cert.CertDomain == oldSNI || cert.CertDomain == oldHost {
					cert.CertDomain = sni
				}
			case "dns", "http", "tls":
				if cert.CertDomain == "" || cert.CertDomain == oldSNI || cert.CertDomain == oldHost {
					cert.CertDomain = sni
				}
			}
		}
	}

	boxInstance, inboundTag, err := s.buildSingBox()
	if err != nil {
		s.nodeInfo = oldInfo
		return err
	}
	if s.box != nil {
		if err := s.box.Close(); err != nil {
			s.logger.Printf("AnyTLS reload: failed to close old box: %v", err)
		}
		s.box = nil
	}

	s.box = boxInstance
	s.inboundTag = inboundTag

	if err := boxInstance.Start(); err != nil {
		_ = boxInstance.Close()
		s.box = nil
		s.nodeInfo = oldInfo
		s.authDirty = true
		return err
	}

	s.logger.Infof("%s node reloaded on %s:%d", nodeInfo.NodeType, s.config.ListenIP, s.nodeInfo.Port)
	return nil
}

func getSingBoxVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/sagernet/sing-box" {
			if dep.Version != "" {
				return dep.Version
			}
			if dep.Replace != nil && dep.Replace.Version != "" {
				return dep.Replace.Version
			}
			break
		}
	}
	return "unknown"
}
