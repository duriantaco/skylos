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


SerializerBase = serializers.Serializer


class AuthorField(SerializerBase):
    name = serializers.CharField()


class DisplayField:
    pass


class DisplayMixin:
    def get_fields(self):
        fields = super().get_fields()
        for name, marker in vars(type(self)).items():
            if isinstance(marker, DisplayField):
                fields[name] = serializers.CharField(read_only=True)
        return fields


class TicketExport(DisplayMixin, TicketSerializer):
    author = AuthorField()
    caption = DisplayField()


class TicketFlags(serializers.Serializer):
    PUBLISHED = serializers.BooleanField()
    UNUSED_LIMIT = 10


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
    TicketExport().data,
    TicketFlags().data,
    TicketSummary,
    TicketBatch,
    TicketDigest,
)
