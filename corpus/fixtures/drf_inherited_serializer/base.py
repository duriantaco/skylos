from rest_framework import serializers


class CommentSerializer(serializers.Serializer):
    body = serializers.CharField()


class TicketSerializer(serializers.Serializer):
    title = serializers.CharField()

    class Meta:
        fields = ("title",)
