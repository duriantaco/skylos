from base import CommentSerializer, TicketSerializer
from rest_framework import serializers
from rest_framework.fields import SkipField as Missing


class TicketDetailSerializer(TicketSerializer):
    comments = CommentSerializer(many=True, read_only=True)
    leftover_limit = 20
    sentinel = Missing()
    fallback = serializers.SkipField()

    class Meta(TicketSerializer.Meta):
        fields = (*TicketSerializer.Meta.fields, "comments")


class TicketPreview(TicketSerializer):
    item_type = CommentSerializer
    latest = item_type()
    first = CommentSerializer()
    CommentSerializer = dict
    options = CommentSerializer(read_only=True)


class Summary(serializers.BaseSerializer):
    def to_representation(self, instance):
        return instance["title"]


class TicketSummary(Summary):
    unused_comments = CommentSerializer(many=True)


class Batch(serializers.ListSerializer):
    pass


class TicketBatch(Batch):
    child = CommentSerializer()
    extra = serializers.CharField()


class TicketDigest:
    pinned = CommentSerializer(many=True)


print(
    TicketDetailSerializer().data,
    TicketPreview,
    TicketSummary,
    TicketBatch,
    TicketDigest,
)
