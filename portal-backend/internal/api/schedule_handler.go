package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"kube-vdi/backend/internal/controllers"
)

func GetScheduleInfo(c *gin.Context) {
	now := time.Now()
	isBusinessHours := controllers.IsBusinessHours(now)
	window := "off-peak"
	preemptionEnabled := false

	if isBusinessHours {
		window = "business-hours"
	} else if DynamicClient != nil {
		// P1: preemptionEnabled is true only when off-peak AND a pending batch job exists >5 min
		hasPending, err := controllers.HasPendingBatchJobOlderThan(c.Request.Context(), DynamicClient, 5*time.Minute)
		if err == nil {
			preemptionEnabled = hasPending
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"window":             window,
		"preemptionEnabled":  preemptionEnabled,
		"nextWindowChangeAt": controllers.NextWindowChange(now).Format(time.RFC3339),
	}})
}
