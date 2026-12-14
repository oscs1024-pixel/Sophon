package agent

import (
	"context"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

type backgroundOrchestration struct {
	mu                 sync.Mutex
	cancel             context.CancelFunc
	status             string
	feedback           []string
	lastError          string
	projectID          string
	primaryAssetID     string
	controlVersion     int64
	leaseOwner         string
	startedAt          time.Time
	updatedAt          time.Time
	persist            orchestrationPersistFunc
	plannerWake        chan struct{}
	planningDirty      bool
	planningGeneration uint64
	workerWake         chan struct{}
	drainWake          chan struct{}
	done               chan struct{}
	doneOnce           sync.Once
	draining           bool
	launched           bool
}

type orchestrationPersistFunc func(status string, lastError string, feedback []string)

func newBackgroundOrchestration(
	cancel context.CancelFunc,
	persist ...orchestrationPersistFunc,
) *backgroundOrchestration {
	now := time.Now().UTC()
	handle := &backgroundOrchestration{
		cancel:      cancel,
		status:      database.AgentOrchestrationRunning,
		startedAt:   now,
		updatedAt:   now,
		plannerWake: make(chan struct{}, 1),
		workerWake:  make(chan struct{}, 1),
		drainWake:   make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
	if len(persist) > 0 {
		handle.persist = persist[0]
	}
	return handle
}

func (o *backgroundOrchestration) markDone() {
	if o == nil {
		return
	}
	o.doneOnce.Do(func() {
		o.mu.Lock()
		done := o.done
		o.mu.Unlock()
		if done != nil {
			close(done)
		}
	})
}

func (o *backgroundOrchestration) markLaunched() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.launched = true
	o.mu.Unlock()
}

func (o *backgroundOrchestration) wasLaunched() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.launched
}

func (o *backgroundOrchestration) waitDone(ctx context.Context) error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	done := o.done
	o.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (o *backgroundOrchestration) signalPlanner() {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.planningDirty = true
	o.planningGeneration++
	wake := o.plannerWake
	o.mu.Unlock()
	o.sendPlannerWake(wake)
}

func (o *backgroundOrchestration) beginPlannerRound() (uint64, bool) {
	if o == nil {
		return 0, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	generation := o.planningGeneration
	dirty := o.planningDirty
	o.planningDirty = false
	return generation, dirty
}

func (o *backgroundOrchestration) planningChangedSince(generation uint64) bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.planningGeneration != generation
}

func (o *backgroundOrchestration) signalPlannerWakeOnly() {
	if o == nil {
		return
	}
	o.mu.Lock()
	wake := o.plannerWake
	o.mu.Unlock()
	o.sendPlannerWake(wake)
}

func (o *backgroundOrchestration) sendPlannerWake(wake chan struct{}) {
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (o *backgroundOrchestration) signalWorkers() {
	if o == nil {
		return
	}
	o.mu.Lock()
	wake := o.workerWake
	o.mu.Unlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (s *Service) WakeProjectOrchestrations(projectID string) int {
	return s.wakeProjectOrchestrations(projectID, true)
}

func (s *Service) wakeProjectWorkers(projectID string) int {
	return s.wakeProjectOrchestrations(projectID, false)
}

func (s *Service) wakeProjectOrchestrations(projectID string, wakePlanner bool) int {
	projectID = strings.TrimSpace(projectID)
	if s == nil || projectID == "" {
		return 0
	}
	s.orchestrationMu.Lock()
	handles := make([]*backgroundOrchestration, 0)
	for _, handle := range s.orchestrations {
		if handle == nil {
			continue
		}
		handle.mu.Lock()
		matches := handle.projectID == projectID &&
			handle.status == database.AgentOrchestrationRunning
		handle.mu.Unlock()
		if matches {
			handles = append(handles, handle)
		}
	}
	s.orchestrationMu.Unlock()
	for _, handle := range handles {
		if wakePlanner {
			handle.signalPlanner()
		}
		handle.signalWorkers()
	}
	return len(handles)
}

func isPlannerSubagentContext(ctx context.Context) bool {
	info, ok := execctx.Subagent(ctx)
	return ok && strings.EqualFold(strings.TrimSpace(info.Kind), "planner")
}

func (o *backgroundOrchestration) plannerChannel() <-chan struct{} {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.plannerWake
}

func (o *backgroundOrchestration) workerChannel() <-chan struct{} {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.workerWake
}

func (o *backgroundOrchestration) beginDrain() {
	if o == nil {
		return
	}
	o.mu.Lock()
	if o.draining {
		o.mu.Unlock()
		return
	}
	o.draining = true
	wake := o.drainWake
	o.mu.Unlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (o *backgroundOrchestration) isDraining() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.draining
}

func (o *backgroundOrchestration) drainChannel() <-chan struct{} {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.drainWake
}

func (o *backgroundOrchestration) setStatus(status string, err error) {
	o.updateStatus(status, err, true)
}

func (o *backgroundOrchestration) setStatusLocal(status string, err error) {
	o.updateStatus(status, err, false)
}

func (o *backgroundOrchestration) updateStatus(status string, err error, persistStatus bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.status = status
	o.updatedAt = time.Now().UTC()
	if err != nil {
		o.lastError = err.Error()
	} else {
		o.lastError = ""
	}
	lastError := o.lastError
	feedback := append([]string(nil), o.feedback...)
	persist := o.persist
	o.mu.Unlock()
	if persistStatus && persist != nil {
		persist(status, lastError, feedback)
	}
}

func (o *backgroundOrchestration) addFeedback(message string) {
	if o == nil {
		return
	}
	message = strings.TrimSpace(message)
	if message == "" {
		return
	}
	o.mu.Lock()
	o.feedback = append(o.feedback, message)
	o.updatedAt = time.Now().UTC()
	feedback := append([]string(nil), o.feedback...)
	status := o.status
	lastError := o.lastError
	persist := o.persist
	o.mu.Unlock()
	if persist != nil {
		persist(status, lastError, feedback)
	}
}

func (o *backgroundOrchestration) takeFeedback() []string {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	items := append([]string(nil), o.feedback...)
	o.feedback = nil
	status := o.status
	lastError := o.lastError
	persist := o.persist
	o.mu.Unlock()
	if persist != nil {
		persist(status, lastError, nil)
	}
	return items
}

func (o *backgroundOrchestration) primaryAsset() string {
	if o == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.TrimSpace(o.primaryAssetID)
}

func (o *backgroundOrchestration) setPrimaryAsset(assetID string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.primaryAssetID = strings.TrimSpace(assetID)
	o.updatedAt = time.Now().UTC()
	o.mu.Unlock()
}

func (o *backgroundOrchestration) clearPrimaryAsset(assetID string) {
	if o == nil {
		return
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return
	}
	o.mu.Lock()
	if o.primaryAssetID == assetID {
		o.primaryAssetID = ""
		o.updatedAt = time.Now().UTC()
	}
	o.mu.Unlock()
}

func (o *backgroundOrchestration) snapshot() map[string]interface{} {
	if o == nil {
		return map[string]interface{}{"status": "idle"}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return map[string]interface{}{
		"status":         o.status,
		"lastError":      o.lastError,
		"feedback":       len(o.feedback),
		"draining":       o.draining,
		"primaryAssetId": o.primaryAssetID,
		"startedAt":      o.startedAt,
		"updatedAt":      o.updatedAt,
	}
}

func (s *Service) orchestrationFor(conversationID string) *backgroundOrchestration {
	if s == nil || strings.TrimSpace(conversationID) == "" {
		return nil
	}
	s.orchestrationMu.Lock()
	defer s.orchestrationMu.Unlock()
	return s.orchestrations[conversationID]
}
