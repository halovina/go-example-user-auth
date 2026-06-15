package broker

import (
	"context"
	"encoding/json"
	"fmt"

	"authservices/internal/ports"

	amqp "github.com/rabbitmq/amqp091-go"
)

type rabbitMQBroker struct {
	conn    *amqp.Connection
	channel *amqp.Channel
	queueName string
}

type NewDeviceAlertPayload struct {
	Email     string `json:"email"`
	IPAddress string `json:"ip_address"`
	UserAgent string `json:"user_agent"`
}

func NewRabbitMQBroker(url string) (ports.EventBroker, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to RabbitMQ: %w", err)
	}

	ch, err := conn.Channel()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to open RabbitMQ channel: %w", err)
	}

	queueName := "new_device_alerts"
	_, err = ch.QueueDeclare(
		queueName, // name
		true,      // durable
		false,     // delete when unused
		false,     // exclusive
		false,     // no-wait
		nil,       // arguments
	)
	if err != nil {
		ch.Close()
		conn.Close()
		return nil, fmt.Errorf("failed to declare RabbitMQ queue: %w", err)
	}

	return &rabbitMQBroker{
		conn:      conn,
		channel:   ch,
		queueName: queueName,
	}, nil
}

func (b *rabbitMQBroker) PublishNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error {
	payload := NewDeviceAlertPayload{
		Email:     email,
		IPAddress: ipAddress,
		UserAgent: userAgent,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal alert payload: %w", err)
	}

	err = b.channel.PublishWithContext(
		ctx,
		"",          // exchange
		b.queueName, // routing key
		false,       // mandatory
		false,       // immediate
		amqp.Publishing{
			ContentType:  "application/json",
			Body:         body,
			DeliveryMode: amqp.Persistent, // make message persistent
		},
	)
	if err != nil {
		return fmt.Errorf("failed to publish RabbitMQ message: %w", err)
	}

	return nil
}

func (b *rabbitMQBroker) SubscribeNewDeviceAlert(ctx context.Context, handler func(email, ip, ua string) error) error {
	msgs, err := b.channel.Consume(
		b.queueName, // queue
		"",          // consumer
		false,       // auto-ack (set to false to acknowledge manually after success)
		false,       // exclusive
		false,       // no-local
		false,       // no-wait
		nil,         // args
	)
	if err != nil {
		return fmt.Errorf("failed to register consumer: %w", err)
	}

	go func() {
		for d := range msgs {
			var payload NewDeviceAlertPayload
			if err := json.Unmarshal(d.Body, &payload); err != nil {
				fmt.Printf("Error unmarshalling RabbitMQ message: %v\n", err)
				d.Nack(false, false) // Reject and discard malformed message
				continue
			}

			// Call the core handler
			err := handler(payload.Email, payload.IPAddress, payload.UserAgent)
			if err != nil {
				fmt.Printf("Error handling new device alert: %v\n", err)
				// Re-queue if it's transient
				d.Nack(false, true)
			} else {
				d.Ack(false)
			}
		}
	}()

	return nil
}

func (b *rabbitMQBroker) Close() error {
	if b.channel != nil {
		b.channel.Close()
	}
	if b.conn != nil {
		return b.conn.Close()
	}
	return nil
}
